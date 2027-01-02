# Changelog

All notable changes to xfeeds are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versioning applies to the **pipeline and its published contracts** — feed paths,
record schema, and manifest fields — not to the feed contents, which change every
six hours by design. A consumer pinning a tag still fetches the same live URLs.

## [Unreleased]

### Removed

- `jacobrakai_honeypot` is retired (`enabled: false`) after 44 failed attempts
  on 16 UTC dates over 14.7 days. Its origin's Cloudflare Tunnel is down
  (HTTP 530, error 1033), and its GitHub mirror's data froze at the same
  moment, so there is no alternative endpoint. It had contributed nothing
  since 2026-12-18, so published output does not change. Retired at
  `retirement_watch` on the maintainer's decision, ahead of the 2027-01-17
  eligibility date. Voting classes go from 16 to 15 (ADR-079).

## [1.1.0-rc.6] - 2026-12-20

Source reliability. Fixes the one failing source that was ours, gives source
outages memory, and retires the one provider that met the retirement criteria.
No scoring rule, tier membership, or feed-path change. The source, code, and
workflow changes restart the candidate window at the first scheduled feed
refresh on rc.6; stable v1.0.1 is unchanged.

### Added

- Operational source reliability (ADR-076). Each `feeds/history.json` entry now
  records a per-source outcome (`source_status`), and every run writes
  `feeds/source-reliability.json` with a stage per enabled, unexpired source,
  from `healthy` to `retirement_overdue`. Only runs that contacted the upstream
  count, and a streak is measured between contacts, so time without contact
  never advances a stage. The run report gains `~ reliability:` lines once a
  pattern exists, and the manifest reports `skipped_by_interval` per source.
- A `reliability` job in `heartbeat.yml` keeps one `automated` issue per
  escalated source, reopened rather than duplicated, updated silently, commented
  only on stage changes, and closed only once the source is healthy or leaves
  assessment. A `reliability-exception` label holds a closed issue for 30 days.
  It never edits `sources.yaml`.
- `scripts/backfill_source_status.py` backfills `source_status` from committed run
  reports so existing outages are credited from their real start.
- The quarterly source-review issue asks for a disposition on every escalated
  source and a one-time re-probe of sources retired for unavailability.

### Fixed

- `dshield_attacks` requests the last completed UTC day
  (`sources/attacks/10000/{previous_utc_day}`) instead of the undated endpoint,
  which answers for the current, still-filling UTC day. That explains the
  source's 12 `empty` runs since admission, all between 00:02 and 05:02 UTC, and
  is the likely cause of the short lists in 76 of the other 177 (ADR-075).
- The source HTTP cache records the URL each entry describes. Validators, 304
  answers, the `min_interval_seconds` shortcut and stale fallback no longer use a
  body or `ETag` cached for a different URL. A 304 with no body for the URL now
  clears the validators, so it cannot repeat indefinitely (ADR-075).
- `ipthreat` CIDR and hyphenated range rows (3,160 on 2026-12-20) are logged as
  `ipthreat_range_rows_not_ingested` instead of as malformed lines. They are
  still not ingested, and published output does not change (ADR-078).

### Removed

- `sblam` is retired (`enabled: false`) after 30.5 days and 71 failed attempts
  on 32 UTC dates. Its server presents an expired certificate for another site,
  and TLS verification is not relaxed. It had contributed nothing since
  2026-11-19, so published output does not change. Voting classes go from 17 to
  16 (ADR-077).

## [1.1.0-rc.5] - 2026-11-21

Pages publishing hardening only. No source, scoring, feed-contract, refresh
quota, or scheduling-cadence change. The workflow change restarts the candidate
window under the existing lifecycle policy; stable v1.0.1 is unchanged.

### Fixed

- The deploy job in `update-feeds.yml` retries `deploy-pages` once, 30 seconds
  after a failure, matching `pages.yml` (ADR-074). On 2026-11-21 the same
  artifact-lookup race failed the refresh run even though `pages.yml` published
  the data 15 seconds later. A second failure still fails the job, and
  `pages.yml` still runs behind it. The window restarts at the first scheduled
  feed refresh on rc.5.

## [1.1.0-rc.4] - 2026-11-20

Pages publishing hardening only. No source, scoring, feed-contract, refresh
quota, or scheduling-cadence change. The workflow change restarts the candidate
window under the existing lifecycle policy; stable v1.0.1 is unchanged.

### Fixed

- `pages.yml` retries `deploy-pages` once, 30 seconds after a failure, so a
  brief lag between artifact upload and artifact lookup no longer leaves Pages a
  build behind until the next refresh (ADR-073). A second failure still fails
  the job. The window restarts at the first scheduled feed refresh on rc.4.

## [1.1.0-rc.3] - 2026-10-30

Operational heartbeat hardening only. No source, scoring, feed-contract, refresh
quota, or scheduling-cadence change. The workflow change restarts the candidate
window under the existing lifecycle policy; stable v1.0.1 is unchanged.

### Fixed

- Transient Pages HTTP/network failures get up to three attempts with bounded
  request deadlines and 5s/10s backoff instead of immediately opening an incident.
- Fresh, stale, invalid, and unreachable manifests have distinct diagnoses.
  Unknown freshness no longer becomes a fictional `9999h` age or an asserted
  deployment failure. Persistent failures still fail the heartbeat.
- Incident updates are serialized, recognize the existing legacy issue title,
  and close only when both committed and published manifests are valid and fresh.
  Failed supplementary history lookup does not prevent the primary alert.
- Offline regression tests exercise the workflow command, retry boundary, and
  actual JavaScript incident handler, including legacy recovery (ADR-072).

## [1.1.0-rc.2] - 2026-10-09

Second v1.1.0 candidate, one day into the window. Restarts the window for one
fix and the source-review issue template; no source or scoring change.

### Changed

- Source-review issue template matches the current admission rules: licences read
  as written, containment recorded as corroboration, ongoing access only.

### Fixed

- The non-commercial tier now gets the GreyNoise and research-scanner caps, and
  the non-commercial and clean manifests report their own capped counts
  (ADR-071). Previously that tier shipped with no scanner cap.

## [1.1.0-rc.1] - 2026-10-08

First v1.1.0 candidate. Opens the release window: six sources from the October
source review (#62) and a per-class contribution report. Feed paths, record
schema, and every existing manifest field are unchanged; the manifest gains
`research_scanners_capped` and `insights.json` gains `class_contribution`.

### Added

- SANS ISC research-scanner labels added as a benign-scanner cap (ADR-070),
  alongside GreyNoise. New `benign_cap` source role, `isc_threatintel` parser,
  and manifest count `research_scanners_capped`.
- Carpathian admitted as an admitting class (ADR-069): CC BY 4.0 first-party
  infrastructure bans, new `carpathian_json` parser, rows limited to the last 30
  days by their own `last_seen`.
- SANS ISC `sources/attacks` admitted inside the existing `dshield` class
  (ADR-068): about 9,200 dated hosts, voting-only in every tier, new `dshield_api`
  parser and per-row `max_row_age_days` filter.
- ReportedIP admitted as an admitting class (ADR-067): CC BY 4.0 community reports
  with documented decay, 82 IPv6 hosts, eligible for `feeds/clean/`.
- jacobrakai honeypot admitted as an admitting class (ADR-066): CC0, self-operated
  sensors, 30-day age-off. Eligible for `feeds/clean/`; first admitting class for
  `telnet-attack`.
- Sblam admitted as a scoring-only `spam-source` class (ADR-065). Votes and
  raises confidence; never admits a record and never appears in a feed file.
- Per-class contribution report (ADR-064): `insights.json` gains
  `class_contribution` with published-record support, leave-one-class-out
  decisiveness, and asymmetric containment for every independence class, and the
  analysis page gains a "What each class contributes" panel. Aggregate only.

### Documentation

- October 2026 source discovery review (#62): lane-structured report in
  `docs/source-discovery-2026-10.md` and a persistent candidate register in
  `docs/SOURCE_CANDIDATES.md`. The discovery brief and lifecycle policy now
  survey by lane and accept paid or credentialed access for scoring-only
  sources. No source, scoring, or workflow change.
- Source review addendum: containment is now measured alongside Jaccard in
  the independence gate, and the register adds Carpathian, IPSpamList,
  FraudGuard, Stratosphere AIP, DigitalSide, and five rejections. No source,
  scoring, or workflow change.
- Source register rebuilt: production sources with role and contribution,
  every candidate, and every historical rejection in one place. Containment is
  recorded as corroboration rather than presumed copying (corrects the entry
  above). Time-limited trials are no longer a path to a source. Sblam is now a
  scoring-only candidate. No source, scoring, or workflow change.

## [1.0.1] - 2026-10-05

GitHub-only operational patch following the burned-in v1.0.0 baseline.

- Hourly trigger opportunities replace three-hourly ones. Actual refresh attempts
  remain capped at four per UTC calendar day, with minimum spacing 5h30 to avoid
  front-loading four attempts early in a day.
- Scheduled, manual, and churn-force runs share the quota guard. A committed
  attempt reservation protects the cap after failed runs or cache loss; a failed
  reservation push aborts before fetching.
- Active refreshes are not cancelled by newer triggers, and queued executions
  check out current main.
- Regression tests replay October 5's skipped run and cover quota boundaries,
  midnight, timezone conversion, duplicates, failed attempts, and corrupt state.
- Source reviews now run quarterly on January/April/July/October 8.
- No outside scheduler or Computer automation. No source/scoring changes.

## [1.0.0] - 2026-10-05

First stable release. Promotes rc.7 plus PR #55, with no new pipeline or source
behavior. The reporting correction excludes acknowledged-expired sources from
the active-source denominator and displays them separately as dormant.

- Records completion of burn-in and the scoped PR #55 disposition in
  `docs/RELEASE_2026-10-05.md`.
- Documents the policy-authoritative band contract with regression coverage.
- Corrects dependency/reviewer guidance and synchronizes release metadata.
- Scheduler hardening is a separately tested post-promotion patch, not described
  as having passed the September burn-in.

## [1.0.0-rc.7] - 2026-09-01

Two fixes found during the rc.6 burn-in. No change to any published contract.

### Added

- **A daily-snapshot source now corroborates itself over time** (ADR-061). The
  Turris greylist publishes what its sensors saw today and nothing about last
  week; thirty daily snapshots hold 85,266 addresses against 10,041 in one. An
  address now contributes if it is in today's snapshot, or if Turris saw it on at
  least two distinct days in thirty *and* most recently within the source's own
  `ttl_days`. Both halves matter: **49.5% of the thirty-day union appears on
  exactly one day**, and a single sighting from four weeks ago is not
  corroboration. Upgrades 604 records from medium to high. The published count
  does not move — Turris is `redistribute: false` and cannot admit.
- `scripts/backfill_sighting_window.py`, a one-time seed from the source's archive
  so the window works on day one rather than a month after merge.
- New `sources.yaml` keys `sighting_window_days` and `sighting_min_days`.

### Changed

- **The feed refresh is scheduled for the scheduler we have** (ADR-062, #50).
  GitHub dropped enough slots that only one day in six saw all four runs and the
  median gap reached 8.26h. The trigger now fires every three hours and a guard
  stands most slots down before contacting any upstream, holding the actual rate
  at four a day and at least four hours apart — stricter than AbuseIPDB's five
  calls a day and Spamhaus's one-hour spacing. A dropped slot is now picked up in
  three hours instead of six. Simulated: gaps over 12h fall from 25.1% to 9.4%.
  Every published statement of cadence remains true.
- The release checklist's manifest-freshness bound moves from eight hours to
  twelve. Under the new schedule a random check finds the manifest under eight
  hours old 86.5% of the time and under twelve 96.9%; eight was failing the
  checklist on a healthy pipeline.


## [1.0.0-rc.6] — 2026-09-01

Cut by the 1 September source review. **No published output changes.** The review
admitted no source, and the one defect it found was latent rather than active — but
it touches `src/` and `sources.yaml`, so the burn-in clock restarts and the window
now closes on or after **2026-10-01**.

### Changed — licensing policy

- **Licences are read as written, and objections are handled by the objector
  (ADR-060).** The project had accumulated one open item per source, each waiting
  on a written confirmation from a maintainer who had not been asked or had not
  replied — Spamhaus, Blocklist.de, bruteforceblocker, Tor, Dataplane,
  StopForumSpam, AbuseIPDB. That queue does not converge, and chasing written
  grants turns a threat-intelligence project into a licence-administration one.

  Each source's terms are now read as written, the reading is recorded in
  `sources.yaml` and surfaced in the manifest, and we publish on it. Anyone who
  disagrees — most likely the publisher — can open an issue or a PR, and removal
  or restriction happens on request without argument.

  This reads permissive and is not: `redistribute: false` is still enforced in
  code with a test, publication still needs two redistributable independence
  classes, and `feeds/clean/` still contains only written grants. What changed is
  who carries the ambiguity. Withholding every source that has not written back
  would have removed four of the six admitting classes on the strength of nobody
  answering an email.

  **The objection path is now in the header of every published feed file**, not
  only the README. The publisher most likely to disagree is the least likely to
  be reading the repository.

  Seven open items closed as decided rather than pending.

### Changed — source lifecycle

- **Staleness is no longer a terminal state (ADR-059).** A stale source used to
  stay stale indefinitely: still fetched four times a day, still voting at a
  damped weight on evidence nobody had vouched for in months. Feodo Tracker sat
  there for 180 days.

  There is now an expiry ceiling. Past `EXPIRY_DAYS` (90) a source is **Expired**
  and contributes nothing at all — its records are dropped before the scorer sees
  them, and it cannot be carried forward from state either. Ninety days is set
  against `docs/staleness-analysis.md`: it is at least twice the longest window in
  which a blocklisted address is still describing the present.

  `dormant: true` now means the same thing — manual expiry. Half-counting evidence
  from a threat we had already declared dead was a distinction without a purpose.

  **Re-admission requires a review.** An expired source does not resurrect itself
  when upstream publishes again; the fresh data is the prompt to review, not the
  review. The expiry date is latched in `feeds/source-freshness.json`, and the
  source stays out until `sources.yaml` carries a `reviewed_on` date on or after
  it. A review dated earlier does nothing, and `reviewed_on` deliberately cannot
  clear `dormant` — a maintainer's statement is only undone by a maintainer.

  Expired sources are **still fetched**, on purpose: the fetch stops being a
  scoring input and becomes a review trigger.

  Lifecycle states go from five to four, all driven by one number.

- **Feodo Tracker now contributes nothing.** Verified harmless first: all 5 of its
  addresses were already withheld and none appeared in the published feed, so
  dropping it moved neither the high nor the medium count. Every mechanism built
  around it — the damped vote, the upgrade path, the suppressed warning — had been
  doing no work for months.

- **`active_voting_classes` no longer counts dormant classes.** They contribute
  nothing, so counting them would restate the ADR-058 overstatement one field to
  the left. The published value is unchanged today (13), because ThreatFox still
  votes for the `abusech` class.

- **The monthly source review moved from the 1st to the 8th.** A candidate tagged
  on the 1st closes its burn-in window on the 1st of the following month —
  exactly when a review opened on the 1st lands, and a review that merges a
  `sources.yaml` change restarts the clock. Deciding a promotion in the same hour
  as a review that might defer it is a trap, and the `rc.6` window would have hit
  it on 2026-10-01. The 8th gives a week of clearance.

- **The dashboard no longer claims an expired source publishes.** Its Publication
  column read the licence flag alone, so Feodo Tracker — which is CC0 — showed
  "yes" next to a source supplying zero records. It now reads "not contributing",
  and expired sources are styled apart from stale ones rather than sharing the
  same amber: it is a different outcome, not a louder version of the same one.

- `category_coverage` entries carry a `status` of `admitting` or
  `corroboration-only`. A bare `0` conflated two different situations: "we cannot
  see this category" and "we see it but may not republish on its authority".
  `botnet-c2` is the second — ThreatFox watches it and votes.

### Fixed

- **Evidence age is now determined by the payload first, then the HTTP header, then
  a content hash (ADR-056).** `docs/source-lifecycle.md` has specified that priority
  order since 2026-08-18 and only the middle step was ever implemented.

  abuse.ch is why the order matters. It serves a `Last-Modified` that moves
  independently of its payload: on 2026-09-01 both Feodo Tracker and SSLBL returned
  `Last-Modified: Tue, 30 Jun 2026 04:53 GMT` while their payloads declared
  2026-03-04 and 2025-01-02 — two feeds frozen fourteen months apart reporting
  transport timestamps fourteen seconds apart. The manifest was recording Feodo's
  evidence as 63 days old when the tracker itself said 180.

  The larger half of the same defect: where no `Last-Modified` was sent, staleness
  was not evaluated at all, because the whole check sat inside `if last_modified:`.
  Three live sources (`abuseipdb_blacklist`, `ipsum_levels`, `threatfox`) send none,
  so they had no freshness gate of any kind.

  Nine payload formats are supported, every one taken from a real recorded response.
  Two guards worth knowing: the scan stops at the first data line, because several
  feeds carry per-row dates that a whole-file sweep would misread as the feed's own;
  and a timestamp more than a day ahead of the run is discarded in favour of the next
  priority, because a broken upstream clock must not manufacture freshness.

  Verified against a live run of all 22 reachable sources. Feodo now reports basis
  `payload` at 180 days; nine sources moved from the header to their own declared
  timestamp; `ipsum_levels` is gated by content hash where it was previously ungated.
  No source was newly marked stale and no new warnings were raised. **The fix is
  protective, not corrective** — Feodo was already dormant and therefore already
  non-admitting, and both the old and new ages exceed its 7-day threshold.

- Staleness is now decided once per source, using the newest evidence across all of
  its URLs. Previously the last URL fetched silently overwrote the verdict of the
  earlier ones, which was arbitrary for `ipsum_levels` and its six files.

- **The dashboard homepage no longer overstates the corroboration base.** It
  rendered the voting-class count as "13 independent evidence classes", which was
  the same overstatement as the manifest's, on the most public surface the project
  has. It now quotes the admitting count and describes the voting-only classes for
  what they are.

- **`RELEASE_CHECKLIST.md` no longer contradicts `source-lifecycle.md` about what
  restarts the burn-in clock.** Step 3 claimed that any content in this file's
  `[Unreleased]` section meant the clock had restarted and the release should not
  proceed. That is wrong. `source-lifecycle.md` is the authoritative statement and
  explicitly excludes documentation, this changelog, citation metadata, and
  `scripts/` — precisely the changes that collect in `[Unreleased]` during a
  candidate window. Only `sources.yaml`, `src/`, and `.github/workflows/` restart
  it.

  The contradiction was live rather than hypothetical: ADR-055 (#49) landed an
  hour after `rc.5` was tagged, touching none of the restarting paths, so step 1
  read the clock as intact while step 3 read it as restarted. Step 3 now defers to
  the path list and gives the `git diff` invocation that settles it.

### Added

- **The manifest now publishes admitting rights, not just voting rights
  (ADR-058).** `active_voting_classes` was being read as a measure of
  corroboration capacity and is not one. ADR-053 made a class count toward
  *admission* only when it is both redistributable and vouched for today; that was
  enforced in `score.py` and reported nowhere.

  Measuring it was worse than the case that prompted it. There are **13 voting
  classes and 6 admitting ones** — `abusech`, `abuseipdb`, `dataplane`, `dshield`,
  `greensnow`, `stopforumspam` and `turris` can corroborate and can never publish
  an address. Four categories have no admitting class at all: `botnet-c2`,
  `abuse`, `spam-source`, `telnet-attack`. Each source's restriction was already
  documented individually; the aggregate was visible nowhere.

  Adds `active_admitting_classes`, `voting_only_classes`, and `category_coverage`
  to the manifest, and `admits` / `admitting_blocked_by` per source.
  `active_voting_classes` is unchanged in both meaning and value — consumers read
  it — and is now accompanied by the fields that make it honest.

  No scoring change. `score.py` already had this right; published output is
  byte-for-byte unchanged.

- `feeds/manifest.json` gains `evidence_time`, `evidence_age_days`, and
  `evidence_basis` per source, so which mechanism decided a staleness verdict is
  visible in the published output. `last_modified` keeps its existing meaning as the
  raw transport signal and is now reported alongside rather than instead — the two
  being conflated is what hid the original defect.
- `feeds/source-freshness.json`, recording when each source's body last changed.
  Committed rather than cached: a cold `actions/cache` would otherwise reset every
  source's change history to "changed just now", making a permanently frozen upstream
  look permanently fresh.

### Changed

- **`sefinek_malicious_ip` stays disabled, now on measured evidence (ADR-057).** The
  ADR-048/051 open item asked for a churn measurement across several runs. The list
  is published from a git repository, so its whole history was read directly instead:
  across 140 upstream commits between 2026-08-01 and 2026-09-01, IPv4 grew
  209,443 → 215,654 and IPv6 5,085 → 5,490 with **zero removals** on any daily
  sample. Rejected under the all-time-list rule despite MIT licensing, the best
  independence of any candidate measured (max Jaccard 0.0035 against a 0.5
  threshold), and 5,490 host-level IPv6 addresses — which would have been the only
  thing found in two cycles capable of closing the ADR-033 IPv6 item.
- The 2026-09-01 discovery cycle surveyed twelve further candidates and admitted
  none. Recorded in issue #52 and in the open items, so the same ground is not
  re-covered. HoneyDB is called out specifically: its data would have passed
  independence and a distributed honeypot network would be a genuinely new class, but
  the Community tier forbids redistribution and embedding outright.

- **One version number is now used everywhere, always (ADR-055).** Landed in #49
  shortly after `rc.5` was tagged, so it ships in this candidate. Between
  `rc.3` and `rc.5` the repository carried two at once: `pyproject.toml` said
  `1.0.0rc5` while `CITATION.cff` said `1.0.0-rc.3`. That was deliberate and
  documented, and it was still wrong.

  The cause was a false constraint. `CITATION.cff` listed a **version-specific**
  DOI for `rc.3` alongside the concept DOI, which pinned the file to that one
  archive — so its `version` field had to lag whenever a candidate was not
  deposited. The version DOI was never required to be there. `CITATION.cff` now
  lists only the concept DOI, which is version-agnostic and therefore never
  constrains the version field, and its `version` tracks `pyproject.toml`
  exactly.

  Two spellings of the one version remain, and are not a disagreement: PEP 440
  requires `1.0.0rc5` in `pyproject.toml` while `CITATION.cff` and the git tag use
  `1.0.0-rc.5`. Forcing one spelling would break either packaging or tag
  conventions, so CI compares them on a canonical form.

  A version-specific DOI may still appear in `CITATION.cff`, but only when it
  names the same version as the rest of the file — in practice at a final release,
  once that release is deposited. Version DOIs per release are recorded in
  `docs/CITABILITY.md`, and remain discoverable from the concept DOI's Zenodo
  version list. `rc.3`'s DOI is unaffected and still resolves.

- `scripts/check_version_agreement.py` is correspondingly stricter. It previously
  had to tolerate the divergence, so it could only demand agreement once
  `pyproject.toml` named a final release — meaning the check was inert during
  every candidate window, which is when changes actually land. That exemption is
  gone. It now also verifies that any non-concept DOI describes the file's own
  version, that the concept DOI is present, and that `date-released` is a real,
  non-future date. All eight behaviours were confirmed by deliberately breaking
  the state.

- Cutting a release candidate now includes bumping `CITATION.cff`, not just
  `pyproject.toml` and the tag. `docs/RELEASE_CHECKLIST.md` step 2 no longer
  documents an intentional disagreement, and instead describes adding the version
  DOI back at promotion.

- `docs/source-lifecycle.md` records that `scripts/` does not restart the burn-in
  clock: nothing in `src/` imports it and it runs only from CI or by hand, so it
  cannot change feed output.

## [1.0.0-rc.5] — 2026-08-24

Fifth release candidate, cut the same day as `rc.4`. No pipeline behaviour
changed; `rc.5` exists because a pre-promotion audit hardened the release path,
and one of those changes touched `.github/workflows/ci.yml`, which restarts the
burn-in clock by policy.

Cutting it the same day costs nothing. `rc.4` was tagged 2026-08-24, so both
windows close on or after **2026-09-24**. The alternative — deferring the version
guard to after promotion, where the checklist had it filed as optional — would
have meant the guard was absent for the one release it was designed to protect.

### Added

- `scripts/check_version_agreement.py`, wired into the `citation` CI job. A
  published Zenodo record is immutable, so a wrong version string in it is
  permanent, and the existing citation checks covered ORCID and licence but not
  version. A blunt equality check between `pyproject.toml` and `CITATION.cff`
  would false-fail, because the CFF deliberately tracks the most recent
  *archived* version while the pipeline moves ahead during a candidate window.
  The guard instead asserts three things that hold regardless: the CFF's
  `version` agrees with the version its own version-DOI `description` names;
  `pyproject.toml` and `CITATION.cff` agree exactly once `pyproject.toml` names
  a final release; and `date-released` is a real, non-future ISO date.

### Changed

- `docs/source-lifecycle.md` now carries the authoritative list of what restarts
  the RC burn-in clock, and `docs/RELEASE_CHECKLIST.md` defers to it rather than
  restating it. The checklist had asserted that workflow changes restart the
  clock while citing a document that did not say so. Presentation-only code under
  `src/` is explicitly *not* carved out, with the reasoning recorded.
- `docs/RELEASE_CHECKLIST.md` corrections found in a pre-promotion audit:
  - The `pyproject.toml` version was described as `1.0.0rc3`; it is `1.0.0rc4`.
  - Two sections contradicted each other on `.zenodo.json` — one said it carries
    no version field, the other said to keep its version in sync. It carries
    none, and the earlier claim that Zenodo derives the version from the git tag
    is wrong for this record: it is API-managed, so the version comes from the
    metadata payload. That payload is now listed as a fourth place carrying a
    version.
  - The `[Unreleased]` changelog section was described as holding the PR #42
    metadata work. That content moved into `[1.0.0-rc.4]` when the candidate was
    cut, so the instruction to "move everything under `[Unreleased]`" would have
    silently done nothing.
  - The freshness check demanded a manifest `generated_at` within six hours.
    Scheduled runs are six hours apart but GitHub's queue delivers them late:
    observed gaps reached 7.17h. Relaxed to eight hours so the check cannot fail
    on a healthy pipeline.
  - The Zenodo step 6 sequence was pseudo-code. It is now the exact call
    sequence, with three documented API behaviours that are easy to get wrong —
    `newversion` takes the version id and rejects the concept id, its response is
    the original record rather than the new draft, and the new draft inherits a
    snapshot of the previous version's files. That last one means the `rc.3`
    tarball must be deleted before publishing or the record permanently carries
    both, so it is now also listed as an irreversible failure mode.

## [1.0.0-rc.4] — 2026-08-24

Fourth release candidate. The `rc.3` burn-in window surfaced a carry-forward
defect that had been demoting corroborated records on three refreshes out of
every four, so the candidate is re-cut rather than promoted. This candidate also
carries the citation and licensing metadata that made the project archivable.

The defect was found from a user observation about addition counts spiking on a
regular cycle. The spikes were real and were correctly guessed to be time-locked,
but the accompanying collapse in *removals* at the same hour is what identified
the cause as internal rather than upstream. Burn-in windows exist for exactly
this.

### Added

#### Project metadata
- `LICENSE` at the repository root. The README had declared MIT since the start,
  but with no licence file the claim was unverifiable by tooling and blocked
  archival — Zenodo and most package indexes expect a licence file so reuse terms
  are unambiguous. `pyproject.toml` now carries `license = "MIT"` and
  `license-files`, so the SPDX expression travels with the built distribution.
- `CITATION.cff` (CFF 1.2.0), which makes GitHub render a "Cite this repository"
  button with pre-formatted APA and BibTeX. Author identity is anchored to ORCID
  iD 0009-0007-2546-2331.
- `.zenodo.json`, committed ahead of any deposit. Without it the Zenodo GitHub
  integration derives authorship from repository contributors, which would credit
  coding-agent and automation commits as authors of the archived record. It
  cannot be added retroactively to a published record, so it has to precede the
  first archived release.
- A `citation` CI job that validates the CFF against its schema, parses
  `.zenodo.json`, and asserts the ORCID iD and licence agree across
  `CITATION.cff`, `.zenodo.json`, and `pyproject.toml`. Metadata that drifts is
  worse than absent metadata, so it is checked rather than trusted.
- `docs/CITABILITY.md`, recording the archival plan: no DOI is minted for a
  release candidate, the clean-provenance tier is the only one eligible for an
  open-access dataset deposit, and the Zenodo webhook choice is one-time and
  irreversible.
- `docs/RELEASE_CHECKLIST.md`, enumerating the `v1.0.0` promotion steps. Three
  files now carry a version string and nothing enforces that they agree; because
  a Zenodo deposit is immutable, a missed bump would permanently disagree with
  the repository's own citation metadata. The checklist also records which steps
  are irreversible and flags the `source-review.yml` cadence switch that has to
  land after the release rather than in it.

### Changed

- The README Releases section named `v1.0.0-rc.1` as the candidate under burn-in;
  corrected to `v1.0.0-rc.3` and made explicit which change classes restart the
  window.
- The README `## License` section now states per-tier data terms in a table
  rather than a single sentence. Code is MIT; feed data is not uniformly
  licensed and cannot be relicensed by aggregation, so the primary, clean, and
  non-commercial tiers are described separately with links to their generated
  licence manifests.

### Fixed

#### Pipeline
- Carry-forward no longer skips a sighting from earlier the same UTC day
  (ADR-054). Observation timestamps are truncated to the day, so a source seen on
  an earlier run of the same day had an age of exactly `0.0` — which the guard
  `age_days <= 0.0` discarded along with genuinely nonsensical negative ages. The
  effect was that carry-forward worked on the first run of each day and was
  silently inert on the other three: a source missing from a mid-day fetch had
  neither a fresh observation nor a carried one, so its independence class
  vanished and every record relying on it was demoted until the next UTC midnight.
  This was the exact regression `carried_observations` was added to prevent
  (ADR-037). Only negative ages are rejected now.

  The visible symptom was a sawtooth in feed size — 6,898 published records at
  01:58 UTC on 2026-08-24 against 6,324 at 13:14, a 9% swing driven purely by
  sampling time. Published volume now settles higher and flatter. That is a
  correction rather than an inflation: the affected records always had the
  corroboration, and the pipeline was failing to count it.

  Per-run churn measurements taken before this fix are overstated and should not
  be cited.

## [1.0.0-rc.3] — 2026-08-19

Third release candidate. The rc.2 burn-in window showed that ADR-052 had stated
the right invariant — fetch time is not evidence time — but only implemented half
of it. A stale or dormant source could not solo-promote, yet it still voted at
full weight and its independence class still counted toward the two classes
required to publish. ADR-053 closes both halves: evidence nobody is vouching for
today is non-admitting.

### Fixed

#### Pipeline
- Unvouched evidence is now non-admitting (ADR-053). ADR-052 stopped a stale or
  dormant source solo-promoting, but its independence class still counted toward
  the two classes required to publish — so an address could be admitted on one
  live source plus an upstream frozen months earlier. Stale and dormant classes
  now join the same non-admitting lane as licence-restricted sources: they may
  upgrade a record that already qualifies on live corroboration, never admit one.
- Stale and dormant votes are actually damped now (ADR-053). ADR-052 described
  corroboration "at a decayed weight", but `recency_factor` decays on
  `last_seen`, which equals the current run on every successful fetch — so a
  frozen upstream voted at full strength indefinitely. A new
  `STALE_EVIDENCE_FACTOR` (0.2, matching `recency_factor`'s floor) applies the
  intended decay.
- Promotion, vote damping, and the admission lane now derive from a single
  `evidence_vouched` predicate, so the three gates cannot drift apart.

#### Dashboard
- Restored the console and analysis footer's vertical padding, which gave the
  licence-tier block visibly cramped spacing beneath the about section. The
  `footer` rule set `padding: 26px 0 44px`, but `<footer class="shell">` meant
  `.shell`'s own `padding` shorthand won on specificity and zeroed it. Now set as
  longhand on `footer.shell`, which preserves `.shell`'s responsive horizontal
  padding at every breakpoint and in print.
- Increased the about band's bottom padding for a balanced transition into the
  footer.

### Changed
- `restricted_corroboration` now counts unvouched classes as well as
  licence-restricted ones. Source names remain omitted, for the same disclosure
  reason as before.
- `uv.lock` corrected: it still recorded the project version as `1.0.0rc1` after
  the rc.2 bump.

## [1.0.0-rc.2] — 2026-08-18

Second release candidate. The rc.1 burn-in window caught a source (Feodo
Tracker) that had been stale for 166 days but could still solo-promote IPs
into the published feed on old evidence. ADR-052 generalises the fix into a
standing policy: fetch time is not evidence time.

### Added

#### Pipeline
- Freshness-gated promotion (ADR-052): a source whose HTTP Last-Modified
  exceeds `min(30 days, ttl_days)` cannot solo-promote. Stale-evidence
  observations may still vote and corroborate at a decayed weight, but cannot
  put IPs into the high-confidence feed on their own.
- Dormant source state (ADR-052): a source marked `dormant: true` in
  `sources.yaml` stays enabled for corroboration but cannot solo-promote, and
  the recurring staleness warning is downgraded to an informational log line.
  Reactivation requires a maintainer review and removing the flag.
- Source lifecycle and discovery policy (`docs/source-lifecycle.md`): defines
  five lifecycle states (Active, Stale watch, Dormant, Retired, Reactivated),
  freshness thresholds, and a recurring source discovery review process with
  documented admission criteria.
- Source discovery review workflow (`.github/workflows/source-review.yml`):
  opens a recurring GitHub issue with a review checklist. Monthly during RC
  burn-in, quarterly after v1.0.0. Does not auto-enable sources.

### Changed
- Feodo Tracker marked `dormant: true`. The families it tracks (Emotet, Dridex,
  TrickBot, QakBot, BazarLoader) have almost no live C2 left after the 2021
  Emotet takedown and Operation Endgame (2024–2026). Its 5 solo-promoted
  records fall out of the high-confidence feed unless fresh evidence from
  another source corroborates them.
- Staleness threshold now uses `min(STALENESS_DAYS, source.ttl_days)` instead
  of a flat 30-day ceiling, so short-TTL sources are caught sooner.
- Dashboard text dedup: removed redundant licence-tier, attribution, and
  false-positive text that appeared two or three times across the about
  section, licensing section, and shared footer. Each piece of information now
  appears once.

### Notes
- This is a `sources.yaml` + scoring-code change that restarts the RC burn-in
  clock.
- ADR-052 supersedes the Feodo-specific note from the 2026-08-15 review pass.

## [1.0.0-rc.1] — 2026-08-18

First candidate for a stable release. The pipeline has run unattended on a
six-hour schedule since 2026-08-12, publishing primary, non-commercial, and
clean-provenance feeds with watchdogs in place. This tag opens a roughly
one-month burn-in window; if no corrective work is needed it will be promoted
to `1.0.0` unchanged.

### Added

#### Pipeline
- Automated collect → normalize → score → filter → emit pipeline, declared in
  `sources.yaml` and run every six hours by GitHub Actions (#4, #8, #9).
- Independence-weighted scoring: only the strongest contribution within a source
  family counts, so mirrored and aggregated public blocklists cannot manufacture
  corroboration (#9).
- Restricted sources may upgrade an indicator's confidence band but can never
  independently admit a record or have their identity published (#13).
- ThreatFox collector plus a compromised-host safeguard (#10).
- AbuseIPDB blacklist collector, consumed for scoring only (#20).
- GreyNoise benign-scanner handling that caps confidence from high to medium
  rather than deleting the record, preserving the consumer's policy choice (#22).
- `benign_scanners_capped` surfaced in the manifest, not only the run report (#23).
- Local cache-seeding helper for offline development (#22).

#### Feeds and licensing
- Per-source licence verification, a separate non-commercial tier, and the
  IPThreat source (#14).
- Clean-provenance tier accepting only sources with a named written licence
  permitting commercial redistribution, with a generated licence-and-credit
  manifest (#24).
- Licence re-audit admitting DataPlane and DShield and rejecting two redundant
  aggregators (#21).
- Aggregate-only credit for sources whose terms grant no redistribution, plus
  published aggregate statistics (#15, #16).
- Dual-track IPv6 support: suffixed `-v4` and `-v6` files alongside stable
  combined URLs, IPv6-aware lookup, a dedicated `iptables6` output, and
  reach-based aggregation expressed in covered `/64` networks (#26, #27).
- Output formats: plain text by confidence band, CSV, JSON, JSON Schema,
  STIX 2.1 bundle, MISP manifest, `iptables`/`ipset`, and `nftables`.

#### Dashboard
- Reader-facing dashboard on GitHub Pages with IP lookup and integration
  examples (#12).
- IPv4 address-spectrum view, run timeline, and ASN windows ranked by
  persistence (#17, #19).
- Operator console plus a separate analysis surface, with a data-first hero and
  consolidated history charts (#29, #33, #34).
- Rationale moved into a reader's guide so the page itself carries data (#31).

#### Operations
- Heartbeat watchdog comparing the committed manifest against the one served by
  GitHub Pages, alerting after four missed refreshes (#28).
- Weekly keepalive protecting the scheduled workflow from GitHub's
  inactivity-based disablement of public-repository schedules (#28).
- Refresh pushes rebase and retry instead of failing when a manual and a
  scheduled run race on `main` (#25).
- Pages publication fallback path and a way to republish on code change (#32).

#### Project
- README, architecture decisions, and a locked source registry (#1, #2).
- `AGENTS.md`, a dependency-ordered task pack, and recorded real-world fixtures
  so coding-agent work stays aligned and tests stay network-free (#3).

### Changed
- FireHOL Level 1 and Emerging Threats compromised IPs disabled after overlap
  analysis; IPsum demoted to a corroboration prior (#2).
- Wide analysis tables wrapped in scroll containers for mobile (#35).

### Removed
- Registration-country mapping, because ASN registration location does not
  establish traffic origin (#18).

### Notes
- Failing checks are repaired rather than suppressed. Disabling, ignoring, or
  loosening a check to make it green is not an accepted fix, and defects found
  by manual review get a regression test.
- No unit test touches the network.

[Unreleased]: https://github.com/neilweitzel/xfeeds/compare/v1.1.0-rc.6...HEAD
[1.1.0-rc.6]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.1.0-rc.6
[1.1.0-rc.5]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.1.0-rc.5
[1.1.0-rc.4]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.1.0-rc.4
[1.1.0-rc.3]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.1.0-rc.3
[1.1.0-rc.2]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.1.0-rc.2
[1.1.0-rc.1]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.1.0-rc.1
[1.0.0-rc.3]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/neilweitzel/xfeeds/releases/tag/v1.0.0-rc.1
