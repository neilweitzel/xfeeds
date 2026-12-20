// Source reliability escalation (ADR-076). Reads feeds/source-reliability.json, which
// the refresh writes from our own run history; no upstream text reaches an issue.
//
// One issue per source, found by a hidden marker naming the source (the title is a
// fallback, so retitling does not fork it):
// - opened when a source reaches an escalated stage, or the most recent closed one
//   reopened, so a source keeps one thread;
// - kept current silently while the stage holds, commented on only when it changes;
// - closed only once the source is healthy (a held recovery) or has left assessment
//   (retired, or expired under ADR-059);
// - a closed issue labelled `reliability-exception` records a maintainer's
//   time-limited exception: it stays closed and only stage changes are noted on it,
//   until 30 days after it was closed; then, if the source is still escalated, the
//   label is removed and the issue reopened, so an exception cannot outlive its term.
// Nothing here changes sources.yaml: retiring or keeping a source is the
// maintainer's decision, recorded in a reviewed PR.
const PREFIX = "xfeeds: source reliability review: ";
const MARKER = /<!-- xfeeds-reliability: source=([A-Za-z0-9_.-]+) stage=([a-z_]+) -->/;
const EXCEPTION_LABEL = "reliability-exception";
const MAX_AGE_HOURS = 48;
const EXCEPTION_DAYS = 30;

const pct = value => (value === null || value === undefined ? "n/a" : `${(value * 100).toFixed(1)}%`);
const labelsOf = issue => (issue.labels || []).map(label => (typeof label === "string" ? label : label.name));

function identify(issue) {
  const match = MARKER.exec(issue.body || "");
  if (match) return { name: match[1], stage: match[2] };
  if (issue.title && issue.title.startsWith(PREFIX)) return { name: issue.title.slice(PREFIX.length), stage: "unknown" };
  return null;
}

function body(name, item, documentTime, runUrl) {
  const windows = Object.entries(item.windows).map(([label, w]) =>
    `| ${label} | ${w.observations} | ${w.usable} | ${pct(w.availability)} | ${w.days_observed} | ${w.episodes} | ${w.rate_applies ? "yes" : "no"} |`);
  const decision = item.stage === "retirement_eligible" || item.stage === "retirement_overdue"
    ? [
      "**A disposition is required.** Record one in a reviewed PR:",
      "",
      "- **Retire**: `enabled: false` with the reason, dates, and this issue in `notes`, an ADR, and a CHANGELOG entry ([source lifecycle](../blob/main/docs/source-lifecycle.md#operational-reliability-adr-076)).",
      `- **Retain with an exception**: an ADR naming the owner, the evidence, and an expiry no more than 30 days out; then label this issue \`${EXCEPTION_LABEL}\` and close it. Past 60 days of outage, retirement is the default.`,
      "- **Fix**: if the failure turns out to be ours, link the fix. Upstream ownership must be shown with evidence before retiring.",
    ]
    : [
      "**Next step:** confirm who owns the failure (our request, the runner, or the upstream) and record the evidence here. Retirement is not yet eligible.",
    ];
  return [
    `<!-- xfeeds-reliability: source=${name} stage=${item.stage} -->`,
    `Source \`${name}\` is at stage **${item.stage}** under [ADR-076](../blob/main/docs/DECISIONS.md).`,
    "",
    `**Decided by:** ${item.basis}`,
    "",
    ...item.reasons.filter(reason => reason !== item.basis).map(reason => `- ${reason}`),
    "",
    "| | |", "|---|---|",
    `| Last status | ${item.last_status ?? "unknown"} |`,
    `| Last observed | ${item.last_observed_at ?? "never"} |`,
    `| Last usable answer | ${item.last_usable_at ?? "never in retained history"} |`,
    `| Failing since | ${item.failing_since ?? "not in a continuous outage"} |`,
    `| Consecutive unusable answers | ${item.consecutive_unusable} on ${item.unusable_utc_dates} UTC dates |`,
    "",
    "| Window | Contacts | Usable | Availability | Days observed | Separate outages | Rate applies |",
    "|---|---|---|---|---|---|---|",
    ...windows,
    "",
    ...decision,
    "",
    `Assessment generated ${documentTime}. Only runs that contacted the upstream count; scheduler gaps, missing keys, and the min-interval cache do not. Run: ${runUrl}`,
  ].join("\n");
}

module.exports = async ({ github, context, core, document, now = Date.now() }) => {
  const repo = { owner: context.repo.owner, repo: context.repo.repo };
  const runUrl = `${context.serverUrl}/${repo.owner}/${repo.repo}/actions/runs/${context.runId}`;
  const generated = Date.parse(document.generated_at || "");
  if (!Number.isFinite(generated) || now - generated > MAX_AGE_HOURS * 3600 * 1000) {
    core.warning(`Reliability assessment is missing a timestamp or older than ${MAX_AGE_HOURS}h (${document.generated_at}); not acting on it.`);
    return;
  }
  const sources = document.sources || {};

  // Every reliability issue, open or closed, grouped by source.
  const all = await github.paginate(github.rest.issues.listForRepo, {
    ...repo, state: "all", labels: "automated", per_page: 100,
  });
  const bySource = new Map();
  for (const issue of all) {
    if (issue.pull_request) continue;
    const id = identify(issue);
    if (!id) continue;
    if (!bySource.has(id.name)) bySource.set(id.name, []);
    bySource.get(id.name).push({ issue, stage: id.stage });
  }

  const comment = (issue, text) => github.rest.issues.createComment({ ...repo, issue_number: issue.number, body: text });
  const update = (issue, fields) => github.rest.issues.update({ ...repo, issue_number: issue.number, ...fields });

  for (const name of [...new Set([...Object.keys(sources), ...bySource.keys()])].sort()) {
    const item = sources[name];
    const entries = (bySource.get(name) || []).sort((a, b) => a.issue.number - b.issue.number);
    const open = entries.filter(e => e.issue.state === "open");
    const closed = entries.filter(e => e.issue.state !== "open");

    // Keep the oldest open thread; close any duplicates into it.
    const [keep, ...duplicates] = open;
    for (const extra of duplicates) {
      await comment(extra.issue, `Duplicate of #${keep.issue.number}; closing automatically.\n\nRun: ${runUrl}`);
      await update(extra.issue, { state: "closed" });
    }

    if (!item) {
      if (keep) {
        await comment(keep.issue, `\`${name}\` is no longer assessed for reliability: it has been retired (\`enabled: false\`) or has expired under ADR-059. Closing automatically.\n\nRun: ${runUrl}`);
        await update(keep.issue, { state: "closed" });
      }
      continue;
    }
    const text = body(name, item, document.generated_at, runUrl);

    if (keep) {
      if (item.stage === "healthy") {
        await comment(keep.issue, `Recovered: \`${name}\` is healthy (was ${keep.stage}); the recovery has held. Closing automatically.\n\nRun: ${runUrl}`);
        await update(keep.issue, { state: "closed", body: text });
      } else if (keep.stage !== item.stage) {
        await update(keep.issue, { body: text });
        await comment(keep.issue, `Stage changed: ${keep.stage} -> **${item.stage}**.\n\n${item.reasons.map(r => `- ${r}`).join("\n")}\n\nRun: ${runUrl}`);
      } else if ((keep.issue.body || "") !== text) {
        // Same stage: keep the numbers current without notifying anyone.
        await update(keep.issue, { body: text });
      }
      continue;
    }

    const latest = closed[closed.length - 1];
    if (latest && labelsOf(latest.issue).includes(EXCEPTION_LABEL)) {
      const closedAt = Date.parse(latest.issue.closed_at || "");
      const expired = !Number.isFinite(closedAt) || now - closedAt > EXCEPTION_DAYS * 86400 * 1000;
      if (expired && item.escalated) {
        await github.rest.issues.removeLabel({ ...repo, issue_number: latest.issue.number, name: EXCEPTION_LABEL });
        await update(latest.issue, { state: "open", body: text });
        await comment(latest.issue, `Exception expired: it was recorded ${EXCEPTION_DAYS}+ days ago and \`${name}\` is still escalated at **${item.stage}**. Reopened; a new disposition is required.\n\nRun: ${runUrl}`);
        continue;
      }
      // A maintainer's exception is in force: never reopen, only note stage changes.
      if (latest.stage !== item.stage) {
        await update(latest.issue, { body: text });
        await comment(latest.issue, `Stage changed under the recorded exception: ${latest.stage} -> **${item.stage}**. Check the exception's expiry.\n\nRun: ${runUrl}`);
      }
      continue;
    }
    if (!item.escalated) continue;
    if (latest) {
      await update(latest.issue, { state: "open", body: text });
      await comment(latest.issue, `Reopened: \`${name}\` is escalated again at **${item.stage}**.\n\nRun: ${runUrl}`);
    } else {
      await github.rest.issues.create({ ...repo, title: PREFIX + name, body: text, labels: ["automated"] });
    }
  }
  if (document.escalated && document.escalated.length) {
    core.notice(`Sources needing a reliability decision: ${document.escalated.join(", ")}`);
  }
};
