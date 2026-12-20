// Source reliability escalation (ADR-076). Reads feeds/source-reliability.json, which
// the refresh writes from our own run history; no upstream text reaches an issue.
//
// One issue per source. It opens when a source reaches an escalated stage, is kept
// current silently while the stage holds, gets a comment only when the stage changes,
// and closes only once a recovery has held or the source has left assessment
// (retired, or expired under ADR-059). Nothing here changes sources.yaml: retiring
// or keeping a source is the maintainer's decision, recorded in a reviewed PR.
const PREFIX = "xfeeds: source reliability review: ";
const MARKER = /<!-- xfeeds-reliability-stage: ([a-z_]+) -->/;
const CLOSED_STAGES = new Set(["healthy", "degraded"]);

const pct = value => (value === null || value === undefined ? "n/a" : `${(value * 100).toFixed(1)}%`);

function body(name, item, documentTime, runUrl) {
  const windows = Object.entries(item.windows).map(([label, w]) =>
    `| ${label} | ${w.observations} | ${w.usable} | ${pct(w.availability)} | ${w.days_observed} | ${w.episodes} | ${w.rate_applies ? "yes" : "no"} |`);
  const decision = item.stage === "retirement_eligible" || item.stage === "retirement_overdue"
    ? [
      "**A disposition is required.** Record one in a reviewed PR:",
      "",
      "- **Retire**: `enabled: false` with the reason, dates, and this issue in `notes`, an ADR, and a CHANGELOG entry ([source lifecycle](../blob/main/docs/source-lifecycle.md#operational-reliability-adr-076)).",
      "- **Retain with an exception**: an ADR naming the owner, the evidence, and an expiry no more than 30 days out. Past 60 days of outage, retirement is the default.",
      "- **Fix**: if the failure turns out to be ours, link the fix. Upstream ownership must be shown with evidence before retiring.",
    ]
    : [
      "**Next step:** confirm who owns the failure (our request, the runner, or the upstream) and record the evidence here. Retirement is not yet eligible.",
    ];
  return [
    `<!-- xfeeds-reliability-stage: ${item.stage} -->`,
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

module.exports = async ({ github, context, core, document }) => {
  const repo = { owner: context.repo.owner, repo: context.repo.repo };
  const runUrl = `${context.serverUrl}/${repo.owner}/${repo.repo}/actions/runs/${context.runId}`;
  const sources = document.sources || {};
  const open = (await github.paginate(github.rest.issues.listForRepo, {
    ...repo, state: "open", labels: "automated", per_page: 100,
  })).filter(issue => !issue.pull_request && issue.title.startsWith(PREFIX));
  const byName = new Map(open.map(issue => [issue.title.slice(PREFIX.length), issue]));

  for (const [name, item] of Object.entries(sources).sort(([a], [b]) => a.localeCompare(b))) {
    const issue = byName.get(name);
    const text = body(name, item, document.generated_at, runUrl);
    if (!issue) {
      if (item.escalated) {
        await github.rest.issues.create({ ...repo, title: PREFIX + name, body: text, labels: ["automated"] });
      }
      continue;
    }
    const previous = (MARKER.exec(issue.body || "") || [])[1] || "unknown";
    if (CLOSED_STAGES.has(item.stage)) {
      await github.rest.issues.createComment({
        ...repo, issue_number: issue.number,
        body: `Recovered: \`${name}\` is ${item.stage} (was ${previous}); the recovery has held. Closing automatically.\n\nRun: ${runUrl}`,
      });
      await github.rest.issues.update({ ...repo, issue_number: issue.number, state: "closed", body: text });
      continue;
    }
    if (previous !== item.stage) {
      await github.rest.issues.update({ ...repo, issue_number: issue.number, body: text });
      await github.rest.issues.createComment({
        ...repo, issue_number: issue.number,
        body: `Stage changed: ${previous} -> **${item.stage}**.\n\n${item.reasons.map(r => `- ${r}`).join("\n")}\n\nRun: ${runUrl}`,
      });
    } else if ((issue.body || "") !== text) {
      // Same stage: keep the numbers current without notifying anyone.
      await github.rest.issues.update({ ...repo, issue_number: issue.number, body: text });
    }
  }

  for (const [name, issue] of byName) {
    if (name in sources) continue;
    await github.rest.issues.createComment({
      ...repo, issue_number: issue.number,
      body: `\`${name}\` is no longer assessed for reliability: it has been retired (\`enabled: false\`) or has expired under ADR-059. Closing automatically.\n\nRun: ${runUrl}`,
    });
    await github.rest.issues.update({ ...repo, issue_number: issue.number, state: "closed" });
  }
  if (document.escalated && document.escalated.length) {
    core.notice(`Sources needing a reliability decision: ${document.escalated.join(", ")}`);
  }
};
