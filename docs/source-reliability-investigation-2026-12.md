# Source reliability investigation, December 2026

Record of the investigation behind v1.1.0-rc.6 (ADR-075 to ADR-078). It states
what was measured, what was concluded, and what was left open, so the next
review starts from evidence rather than memory.

Times are UTC unless marked ET (America/New_York).

## Starting point

The 2026-12-20 01:54 refresh reported 25 of 29 active sources ok, with one
dormant source (`feodo_tracker`, expired under ADR-059 and out of scope here).
Four were not:

| Source | Reported | Owner | Disposition |
|---|---|---|---|
| `dshield_attacks` | empty | **xfeeds** | Fixed (ADR-075) |
| `sblam` | TLS verify failure | upstream | Retired (ADR-077) |
| `jacobrakai_honeypot` | HTTP 530 | upstream | Monitored under ADR-076 |
| `carpathian` | HTTP 502 | upstream | Monitored under ADR-076 |

## Method

1. **Run history.** All 404 committed `feeds/run-report.txt` versions
   (2026-08-12 to 2026-12-20) were parsed into per-source outcomes. Refresh
   reservation commits were not counted as runs.
2. **Production logs.** The retained Actions logs for the 2026-12-20 01:54 and
   2026-12-19 12:02 refreshes were read for request status and parser events.
3. **A production-equivalent probe.** The sandbox used for this work sits behind
   a TLS-intercepting proxy, and SANS ISC blocks its address, so its own requests
   were not evidence. A one-off, read-only workflow on a GitHub-hosted runner
   ([run 50574936381](https://github.com/neilweitzel/xfeeds/actions/runs/50574936381),
   2026-12-20 03:19) made the requests instead, from a temporary branch that has
   since been deleted. TLS verification stayed on throughout.
4. **External references:** DNS over HTTPS for Sblam's addresses, and the
   providers' own pages.

## Findings

### `dshield_attacks`: ours

- 12 empty runs since admission, all between 00:02 and 05:02. A further 76 of the
  177 non-empty runs parsed fewer than 9,990 rows, at almost every hour of the
  day, and 10 parsed fewer than 1,000; those 10 all fell between 00:48 and
  07:41.
- The logs show HTTP 200 with no malformed-row, row-age, or payload-shape
  warning, so the parser received an empty JSON array.
- Runner probe at 03:19: the undated endpoint returned 0 rows, the endpoint dated
  2026-12-20 returned 0, and the endpoint dated 2026-12-19 returned 10,000 rows,
  every `lastseen` 2026-12-19.
- Conclusion: the undated endpoint answers for the current, still-filling UTC
  day.
- Fix: request the last completed UTC day. Because that URL changes daily, the
  source cache was scoped to its URL (ADR-075).

### `sblam`: upstream, retired

- Last usable answer 2026-11-19 03:23 (2026-11-18 10:23 PM ET). After that, 71
  failed attempts on 32 UTC dates over 30.5 days: 67 certificate failures and 4
  `Network is unreachable`.
- The runner probe found 83.169.2.68 presenting a certificate for `crates.rs`,
  expired 2018-08-01 and chained to the retired DST Root X3. OpenSSL, curl and
  Python all reject it.
- The unreachable errors come from the published IPv6 address: GitHub runners
  have no IPv6 route.
- No alternative endpoint is documented. Relaxing TLS was rejected.
- Retired; it is re-probed at each quarterly review (ADR-077).

### `jacobrakai_honeypot`: upstream, monitored

- HTTP 530 since 2026-12-18 17:42, after the last usable answer at 11:22 that
  day. The runner gets HTTP 530 for both the feed and the site root, and the
  feed's body is Cloudflare `error code: 1033`: the origin's Cloudflare Tunnel
  is down.
- Before the outage it was reported `stale` in 26 of 64 runs between 2026-11-20
  and 2026-12-18, an evidence-freshness matter that ADR-052/053 already handle.
- Left enabled. ADR-076 measures a streak between contacts, so if the outage
  continues, the first refresh that fails on or after 2026-12-25 17:42 UTC
  (12:42 PM ET) moves it to `upstream_review`, and the next heartbeat opens the
  review issue. A retirement decision becomes due at the first failed contact 30
  days in (2027-01-17 17:42 UTC, 12:42 PM ET, at the earliest), provided the
  attempt and date floors are met.

### `carpathian`: upstream, monitored

- HTTP 502 from the provider's own nginx (`x-carpathian-routes:
  platform-backend`), while `carpathian.ai` answers 200.
- It has flapped: failures on 2026-11-13, 2026-12-17 and 2026-12-19, with
  recoveries in between. The current streak began 2026-12-19 01:16 (2026-12-18
  8:16 PM ET).
- If unbroken, the first refresh that fails on or after 2026-12-26 01:16 UTC
  (2026-12-25 8:16 PM ET) moves it to `upstream_review`, and the next heartbeat
  opens the review issue. If it keeps flapping, the rolling-rate path judges it
  once a window holds two separate outages.

### Shared causes, ruled out

No two of the four failures share a cause:

- Each began on a different date.
- Each fails differently: a certificate, a Cloudflare tunnel, an origin gateway,
  and an empty array.

Nothing under `src/`, `sources.yaml`, `.github/workflows/`, or the dependencies
changed in the days before any onset. The nearest changes, #80 and #81
(2026-11-21), came after Sblam's onset and touched only the Pages and refresh
deploy steps and the version; nothing else changed until #85 (2026-12-20),
after every onset.

### Other sources in the 90-day audit

- `threatfox`: 4 `incomplete chunked read` failures, 2026-11-22 to 11-25, and
  one HTTP 502 on 2026-09-26, each recovered. Transient.
- `greensnow`: 10 HTTP 503s from 2026-09-21 to 11-16: six single-run failures
  and one four-run streak (2026-11-15 09:20 to 11-16 09:37, about 24 hours),
  then recovered. Transient.
- `ipthreat`: 3,160 rows logged as malformed on 2026-12-20 are well-formed CIDRs
  and ranges. They are still excluded, now counted as such (ADR-078).

### Dashboard showing an older build

- On 2026-12-20 the live Pages `manifest.json` and the committed one agreed
  (`generated_at` 01:54:31).
- Every recent Pages deploy succeeded within about a minute of its refresh
  commit, and Pages serves the file with `cache-control: max-age=600`.
- The earlier mismatch could not be reproduced. The most likely explanation is a
  cached copy on the retrieval side, not a deployment fault. That is not proven,
  and no change was made for it.

## Policy outcome

ADR-076 gives source outages memory:

- Per-run outcomes are recorded in `feeds/history.json`, backfilled from the run
  reports in the same change.
- A stage per source is written to `feeds/source-reliability.json`.
- Escalation issues come from the heartbeat workflow.
- Retirement is a maintainer's reviewed decision after the upstream's ownership
  is shown.

The full rules are in
[`source-lifecycle.md`](source-lifecycle.md#operational-reliability-adr-076).

## Open after rc.6

- **The dated ISC request in the 00:00 to 05:00 UTC window.** It has not yet been
  observed in the window where the undated request came back empty; the probe
  ran at 03:19. Check the first rc.6 refreshes in that window. An empty
  completed day would still be reported as `empty`.
- **`jacobrakai_honeypot` and `carpathian`.** These need nothing manual unless
  their issues open; the dates are above. If the `jacobrakai_honeypot` issue
  opens, check whether its GitHub repository
  (`jacobyoby/honeypot-blocklist`, which answered HTTP 200 during the probe) is
  a maintained alternative endpoint before any retirement decision.
- **IPThreat range ingestion.** A possible future proposal with its own
  measurement. It is not scheduled.
