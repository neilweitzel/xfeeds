# xfeeds

**A self-updating, open threat intelligence feed.**

xfeeds publishes curated lists of known-bad IP addresses that anyone can pull into a firewall, WAF, reverse proxy, or SIEM. The repository itself is the distribution mechanism: feeds are plain files under `feeds/`, regenerated on a schedule by GitHub Actions and served over GitHub Pages.

What makes it different from the dozens of public blocklists it draws on: **xfeeds only publishes what independent sources agree on.** Most public feeds quietly mirror each other, so naive aggregation manufactures false confidence. xfeeds models that dependency explicitly and throws away the ~77% of candidate IPs that only one independent sensor network has ever seen.

---

## Background

xfeeds started as a one-time publication. During a ThreatX SOC "do good" day, ~5 million WAF match events were analyzed to profile the sources of nefarious HTTP traffic. The resulting IPs were validated against GreyNoise to strip benign scanner noise — GreyNoise had previously seen 71 of them and had already tagged 33 as malicious, leaving 2,901 previously-unpublished bad actors. That snapshot lives on, frozen, as `legacy/IP_List` (2,973 entries, April 2022).

That dataset is stale and there is no longer a private WAF telemetry source behind it. **Phase 2 replaces one-time human curation with an automated aggregation pipeline built on public, free-to-use intelligence.**

---

## Design principles

1. **Automate.** No manual steps. A scheduled workflow ingests, normalizes, scores, filters, and commits.
2. **Corroborate, don't concatenate.** Value comes from independent agreement, not from republishing someone else's list.
3. **Be conservative.** A published block feed must be safe to drop traffic on. False positives are the primary risk.
4. **Be transparent.** Every published IP traces back to the sources, licences, and scores that put it there.
5. **Cost nothing to run.** Free tiers and GitHub-hosted runners only.
6. **Stay current, stay boring.** Newest tool that has universal support and can be swapped out later.

---

## Technology stack

Full rationale, alternatives considered, and measurements in [`docs/DECISIONS.md`](docs/DECISIONS.md).

| Layer | Choice | Rationale |
|---|---|---|
| Runtime | **Python 3.13** (floor 3.11, CI also tests 3.14) | One release behind newest — complete wheel coverage, supported to Oct 2029 |
| Packaging | **uv** + `pyproject.toml` + `uv.lock`, exact version pinned in CI | Fast, but chosen because its metadata is standard `[project]` — pip and Poetry read the same file |
| HTTP | **httpx** (sync) | HTTP/2, real timeouts, first-class test mocking |
| Validation | **pydantic v2** | Publishes a JSON Schema for consumers for free |
| Retries | **tenacity** | Policy for 429/5xx that transport-level retry doesn't cover |
| CLI / logs / config | **typer**, **structlog** (JSON), **pyyaml** | Boring, stable, SIEM-ingestible logs |
| Interop | **STIX 2.1** | Deterministic, hand-built emitter; no `stix2` dependency |
| Quality | **ruff**, **mypy --strict**, **pytest** + **pytest-httpx** | One linter binary; no unit test touches the network |
| State | `feeds/all.json` — no database | Self-contained repo, every state change reviewable in a diff |

Deliberately **not** used: `netaddr` (stdlib `ipaddress` suffices), `orjson`/`pandas`/`polars` (wrong tool at 50k records), a database, free-threaded Python, and a TAXII server.

---

## Architecture

```
 upstream sources ──► collectors ──► normalizer ──► scorer ──► filters ──► emitters ──► feeds/
   (HTTP fetch)        (per-source     (dedupe,      (independence  (allowlist,  (txt, csv, json,
                        parsers)        CIDR expand,   -weighted,     aging,       stix, misp,
                                        validate)      saturating)    sanity caps) nftables)
```

| Stage | Responsibility |
|---|---|
| Collect | Fetch over HTTPS with retry/backoff, ETag caching, per-source timeout and minimum interval. A failing source degrades the run; it never fails it. |
| Normalize | Parse into a common record: `ip`, `cidr`, `source`, `independence_class`, `first_seen`, `last_seen`, `categories[]`. Validate as public IPv4/IPv6. |
| Score | Independence-weighted confidence with recency decay and exponential saturation. |
| Filter | Drop allowlisted, reserved, and known-good infrastructure. Enforce CIDR-width and feed-size caps. Enforce per-source `redistribute` flags. |
| Emit | Write feed artifacts, `feeds/manifest.json`, and a run report. |
| Publish | Commit changed files to `main`; open an issue on anomalies. |

---

## Sources

Configured entirely in [`sources.yaml`](sources.yaml). Adding a source means adding a YAML entry and, if the format is new, a parser — never a pipeline change.

For what each upstream documents about its own sensors and scoring — and why we derive our own score from independent presence rather than composing theirs — see [`docs/source-methodology-2026-08.md`](docs/source-methodology-2026-08.md).

**Fifteen active voting classes** (8 admitting, 7 voting-only as of 2027-01-02), each a distinct sensor network, reporter community, or research team. AbuseIPDB and ThreatFox are keyed sources: both are enabled in `sources.yaml`, and both skip cleanly when their key is absent from the environment, so a fresh clone with no secrets still produces a correct feed and simply gains accuracy once the keys are set. `ABUSEIPDB_API_KEY` was added to repo secrets on 2026-08-14; AbuseIPDB remains `redistribute: false` per ADR-012, so it raises confidence without contributing rows to any published file.

| Source | Class | Weight | Volume (2026-11-23) | Notes |
|---|---|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) v4/v6 | `spamhaus` | 1.0 | 1,752 + 90 CIDRs | Auto-promotes to high confidence |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | `abusech` | 1.0 | 0 (expired) | **Expired** (`dormant: true`) — frozen since March 2026, contributes nothing |
| ThreatFox | `abusech` | 1.0 | ~2,662 (keyed) | Auth-Key mandatory; scoring only (`redistribute: false`) |
| [Blocklist.de](https://blocklist.de/) (`all` + `strongips`) | `blocklist_de` | 0.8 | 22,574 + 281 | Largest independent admitting sensor net |
| [CINS Army](https://cinsscore.com/) | `cins` | 0.8 | 15,000 | No formal licence — see ADR-012 |
| [IPThreat](https://ipthreat.net/) | `ipthreat` | 0.8 | 3,813 | CC BY-SA 4.0; clean-tier eligible, excluded from non-commercial tier (ADR-041/042) |
| [AbuseIPDB](https://docs.abuseipdb.com/) | `abuseipdb` | 0.9 | 10,000 | Scoring only, not redistributed |
| [ReportedIP](https://reportedip.com/) | `reportedip` | 0.7 | 10,601 | CC BY 4.0; clean-tier eligible; includes IPv6 hosts (ADR-067) |
| [DataPlane.org](https://dataplane.org/) (6 feeds) | `dataplane` | 0.7 | ~149,620 rows | Own SSH/Telnet/SMTP/VNC/proto41 sensors. Scoring only in **both** tiers |
| [Turris Sentinel](https://view.sentinel.turris.cz/) | `turris` | 0.7 | 9,418 | CC BY-NC-SA 4.0 — non-commercial tier only (ADR-041/061) |
| GreenSnow | `greensnow` | 0.6 | 2,247 | Scoring only, not redistributed (ADR-040) |
| Binary Defense | `binary_defense` | 0.6 | 613 | Requires browser-like UA |
| bruteforceblocker + ET compromised-ips | `bruteforceblocker` | 0.6 | 570 + 596 | Class-pinned (Jaccard 0.953); ET carries an explicit BSD grant for `feeds/clean/` (ADR-051) |
| [Carpathian](https://api.carpathian.ai/public/threat-intel/blocklist.json) | `carpathian` | 0.6 | 647 | CC BY 4.0; clean-tier eligible; 30-day per-row age cap (ADR-069) |
| [DShield](https://isc.sans.edu/api/) (`block` + `attacks`) | `dshield` | 0.5 | 20 × /24 + 9,999 | `block` in non-commercial tier (CC BY-NC-SA); `attacks` voting-only in all tiers (ADR-068) |
| [StopForumSpam](https://www.stopforumspam.com/) | `stopforumspam` | 0.5 | 55,414 | Scoring only, not redistributed (ADR-050) |

**Not voting, and why** — the important half of the design:

| Source | Status | Reason |
|---|---|---|
| IPsum L3–L8 | Prior only, weight 0 | Aggregates 30+ lists including most of ours. 35% of Blocklist.de and 64% of Binary Defense reappear inside it. |
| SANS ISC research scanners | Benign cap (`benign_cap`) | Curated research/measurement scanner labels (Censys, Shodan, Shadowserver, etc.); caps `HIGH → MEDIUM` without voting or redistributing (ADR-070/071). |
| Tor exits | Tag only | Blocking Tor is the consumer's policy choice, not a threat assertion. |
| FireHOL level1 | Disabled | Its header declares it composed of sources we already ingest — and it spans 611M addresses including `224.0.0.0/3`. |
| SSLBL (IP list) | Disabled | Not empty — **retired**. The file says "deprecated on 2025-01-03". |
| Sblam | Disabled | **Retired 2026-12-20** after 30 days of failed answers: its server presents an expired certificate for another site. Re-probed at each quarterly review (ADR-077). |
| jacobrakai honeypot | Disabled | **Retired 2027-01-02** after 44 consecutive failed answers: its origin's Cloudflare Tunnel is down (HTTP 530, error 1033), and its GitHub mirror froze at the same moment. Re-probed at each quarterly review (ADR-079). |
| [sefinek](https://github.com/sefinek/Malicious-IP-Addresses) | Disabled | MIT and the most independent list we have measured, but measured across 140 upstream commits it removes **nothing** — zero retractions in 32 days. See ADR-057. |
| [duggytuxy Data-Shield](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) | Disabled | Claims own probes; contains **90.7% of everything we publish**. A re-aggregator by measurement. |

---

## Scoring

```
raw = Σ over distinct independence classes:
        max(weight × recency_factor × severity for sources in that class)

recency_factor = max(0.2, 1 − days_since_last_seen / ttl_days)
score = 100 × (1 − exp(−raw))
```

One vote per class, and exponential saturation, so no single source can alone reach the top band. Spamhaus DROP membership and active abuse.ch C2 listings promote directly — justified by precision rather than agreement.

### Three tiers

| Directory | Contents | Licence |
|---|---|---|
| `feeds/` | Everything we may republish | Per-source; several publishers grant nothing explicitly |
| `feeds/noncommercial/` | Adds CC BY-NC-SA sources | CC BY-NC-SA 4.0 |
| `feeds/clean/` | **Only** sources with a written, named licence permitting commercial redistribution | Per-source, all permissive — see `clean/LICENSE.txt` |

Use `feeds/clean/` if you have to satisfy a legal review. It is much smaller — 1,161 entries against 12,210 on a 2026-11-23 run (up from 23 against 4,270 when the tier launched in August 2026, before explicit-licence sources such as ReportedIP, Carpathian, and jacobrakai were admitted) — and that is the trade: the primary feed also contains data from publishers who distribute freely but never actually granted a reuse licence, and absence of a prohibition is not a grant. `clean/LICENSE.txt` names the licence, the licence URL and the required credit for every contributing source. See ADR-051.

Only classes we are licensed to republish count toward the threshold that admits a record. Sources we may consume but not republish (AbuseIPDB, GreenSnow, ThreatFox, DataPlane, StopForumSpam, plus Turris and DShield in the primary tier) can raise a record from medium to high, but can never bring one into the feed on their own, and their names are withheld from published records so the feed cannot disclose their membership. See ADR-035.

That split is what makes a restricted source safe to use, and ADR-048 measured the payoff: adding DataPlane and DShield left the published count **unchanged at 3,518** while upgrading 375 records from medium to high. Pure corroboration, zero new exposure.

### A source that stops publishing eventually stops counting

A successful fetch means the endpoint answered, not that anything behind it is current. Evidence age is taken from the source's own declared publication time where it has one, falling back to the HTTP `Last-Modified` header and then to a content hash — in that order, because [abuse.ch serves a `Last-Modified` that moves independently of its payload](docs/DECISIONS.md).

Three states follow from that one number:

| Evidence age | State | What it contributes |
|---|---|---|
| within `min(30 days, ttl_days)` | **Active** | full vote, can admit, can promote |
| past that, up to 90 days | **Stale** | damped ×0.2, cannot admit, cannot promote |
| past 90 days, or `dormant: true` | **Expired** | **nothing** — records dropped before scoring |

Expired sources are still fetched. The fetch stops being a scoring input and becomes a review trigger: `evidence_age_days` falling in the manifest is what tells a maintainer the upstream is alive again.

**They do not come back on their own.** Re-admission needs a `reviewed_on` date in `sources.yaml` on or after the expiry recorded in `feeds/source-freshness.json`, which is the point at which somebody re-checks the licence, the sensor method, and the content shape. Fresh data is the prompt to review, not the review. Full policy in [`docs/source-lifecycle.md`](docs/source-lifecycle.md).

### Voting is not admitting

Those are two different rights, and the difference is larger than it looks. As of 2027-01-02 there are **15 voting classes and 8 admitting ones**. The other seven — `abusech`, `abuseipdb`, `dataplane`, `dshield`, `greensnow`, `stopforumspam`, `turris` — can strengthen a record that two live classes already admitted, and can never be one of those two, because their licence forbids redistribution or the upstream behind them has stopped publishing.

`manifest.json` reports both, plus `voting_only_classes` and a per-category `category_coverage` block. Four categories currently have **no** admitting class at all (`telnet-attack` had an admitting class with `jacobrakai` from ADR-066 until its retirement in ADR-079):

| Category | Voting | Admitting | Why |
|---|---|---|---|
| `botnet-c2` | 1 | 0 | Feodo Tracker expired, ThreatFox non-redistributable |
| `abuse` | 2 | 0 | StopForumSpam and DataPlane both non-redistributable |
| `spam-source` | 2 | 0 | the same two |
| `telnet-attack` | 1 | 0 | DataPlane (`dataplane_telnetlogin`) non-redistributable; `jacobrakai` retired in ADR-079 |

Those are reported as `status: "corroboration-only"` rather than as a bare zero, because the two situations a zero could mean are very different: we watch all four categories and vote on them, we just may not publish an address on that evidence alone. It is a licensing outcome, not a blind spot. See ADR-058.

For `botnet-c2` specifically the free ecosystem has no fix, and the 2026-09-01 review measured why: ET's `emerging-botcc.rules` is generated from abuse.ch and carries the identical five dead addresses as Feodo; Viriback states no licence and accumulates back to 2019; TweetFeed is CC0 but its sensor method is "somebody tweeted it". The one live, high-quality option is ThreatFox, and licence is the single thing blocking it.

Measured against live data at initial calibration on 2026-08-11, of 54,241 unique candidate IPs:

| Distinct classes | IPs | Share | Band |
|---|---|---|---|
| 1 | 42,034 | 77.5% | withheld |
| 2 | 10,294 | 19.0% | medium |
| 3+ | 1,913 | 3.5% | high |

That initial 11-class calibration produced ~2,000–4,000 high-confidence entries. With 17 active voting classes as of 2026-11-23, **235,798** observed addresses narrow to **12,210 published** (**8,745 high**, **3,465 medium**), with **81.8%** (`192,853`) seen by only a single class and withheld. Discarding the overwhelming majority of single-source input is the product working, not a bug.

---

## Using the feeds

Live at **https://neilweitzel.github.io/xfeeds/** — a dashboard with current
counts, history and per-source status, plus every artifact below.

Pages is the canonical URL rather than `raw.githubusercontent.com`, which caps
near 5,000 requests/hour/IP and blocks the IP for 30 minutes when exceeded.

| File | Family | Use |
|---|---|---|
| `high-confidence.txt` | both | Safe-to-block. One IP or CIDR per line, `#` comments. |
| `high-confidence-v4.txt` | IPv4 | Same, IPv4 only. **Use this if your tooling is single-stack.** |
| `high-confidence-v6.txt` | IPv6 | Same, IPv6 only. |
| `medium-confidence.txt` | both | Challenge or rate-limit rather than a hard block. |
| `medium-confidence-v4.txt` / `-v6.txt` | one each | Family-split equivalents. |
| `all.csv` | both | MISP CSV feeds, OpenCTI CSV mappers, Splunk lookups. Carries `address_family` and `source_reference`. |
| `all.json` + `schema.json` | both | Full provenance, with a published JSON Schema. |
| `stix-bundle.json` | both | STIX 2.1 — OpenCTI, Elastic, most TIPs. |
| `misp-manifest.json` | both | Native MISP feed. |
| `nftables.conf` | both | `blocklist4` and `blocklist6` sets in one file. |
| `iptables.ipset` | IPv4 | ipset restore format, set `xfeeds`. |
| `iptables6.ipset` | IPv6 | ipset restore format, set `xfeeds6`. An ipset holds one family. |
| `manifest.json` | — | Per-source status, licences, counts, deltas, per-family breakdown. Carries both `active_voting_classes` and `active_admitting_classes` — see below, they are different numbers. Also `evidence_time`, `evidence_age_days`, and `evidence_basis` per source — how old the upstream's own data is, and which of the three mechanisms in [`docs/source-lifecycle.md`](docs/source-lifecycle.md#how-evidence-age-is-determined) established that. Distinct from `last_modified`, which is the raw HTTP header and is not always honest about the payload behind it. |
| `source-freshness.json` | — | When each source's body last actually changed. Backs the content-hash arm of evidence ageing for sources that declare no timestamp. |
| `history.json` | — | Rolling per-run history behind the charts. |

The combined files carry both address families and are unchanged — existing
firewall URL tables keep working. If your tooling is single-stack, point it at the
suffixed file: a v4-only parser will choke on an IPv6 line.

**ipset / iptables**

An ipset holds exactly one address family, so IPv6 needs its own set and rule.
Skip the second pair if you are single-stack IPv4.

```bash
curl -sS https://neilweitzel.github.io/xfeeds/iptables.ipset  | sudo ipset restore -!
sudo iptables  -I INPUT -m set --match-set xfeeds  src -j DROP

curl -sS https://neilweitzel.github.io/xfeeds/iptables6.ipset | sudo ipset restore -!
sudo ip6tables -I INPUT -m set --match-set xfeeds6 src -j DROP
```

**nftables**

```bash
curl -sSO https://neilweitzel.github.io/xfeeds/nftables.conf
sudo nft -f nftables.conf
```

**Anything else** — pfSense and OPNsense URL tables, MikroTik address lists,
Cloudflare lists, nginx `deny` maps: point them at `high-confidence.txt`, or at
`high-confidence-v4.txt` if the target only understands IPv4.

### IPv6 coverage

xfeeds publishes IPv6 as a separate track. It is small and structurally different
from the IPv4 feed: **90 prefixes in `high` from a single source family, Spamhaus
DROPv6**, plus a handful of corroborated `/128` hosts in `medium` (4 on the
2026-11-23 run, agreed on by Blocklist.de and ReportedIP).

**What the limitation actually is.** The 90 high-confidence prefixes are promoted
on Spamhaus's precision alone. So are 1,751 IPv4 records — 20% of the IPv4
high-confidence feed rests on exactly the same basis. The problem with IPv6 `high`
is not that the data is weaker; it is that there is no second source corroborating
those prefixes and nothing covering for it if that source degrades. Treat it as a
**concentration risk**, not a quality one. The feed header says so, and says it
only while it remains true — the notice is computed from the independence-class
count.

**The prefixes are wide on purpose.** /29 to /48, with no individual addresses in
`high`. General IPv6 practice is to work at /64 and to treat a /32 as an entire
ISP that should almost never be blocked wholesale. DROP is the documented
exception: it lists netblocks leased or stolen outright by criminal operations,
published for firewall and backbone use, where the whole allocation is the finding.

Applying the IPv6 feed covers **11,494,981 /48 sites**, and 18 `/29` entries
account for 82% of that. Entry count is a poor guide here — review the widest
entries before deploying them. The dashboard breaks this down by prefix width.

**Most host-level IPv6 observations are still withheld.**
Blocklist.de (~328 IPv6 hosts) and ReportedIP (~37 IPv6 hosts) are both
redistributable, and adding ReportedIP (ADR-067) produced the first corroborated
IPv6 host entries in `medium-confidence-v6.txt` — 4 hosts on 2026-11-23. Zero of
those hosts fall inside a Spamhaus DROPv6 prefix: the two kinds of sources
observe different things — compromised individual hosts versus criminal-controlled
allocations — so they cannot corroborate each other even in principle. Meanwhile
larger non-redistributable IPv6 host feeds (such as StopForumSpam at ~4,263 IPv6
observations) cannot admit records on their own. `insights.json` reports the
per-source IPv6 observation counts so this stays measurable.

**Which file.** Single-stack IPv4: `high-confidence-v4.txt` and `iptables.ipset`.
Dual-stack: both, or `nftables.conf`, which has always carried both families in
separate sets.

Pull every 6 hours or less often. The feed is rebuilt on a 6-hour cadence, so
polling faster only wastes both our bandwidth.

### Why an address is or is not listed

```bash
uv run xfeeds explain 45.33.32.156
uv run xfeeds explain 2001:678:254::1
```

Prints the sources that reported it, their independence classes and weights, the
score, and — if it was excluded — which specific rule excluded it. This is the
tool for triaging a false-positive report.

Where the upstream publishes a stable listing identifier, it is carried through as
`source_reference` in `all.json` and `all.csv` and shown in the dashboard lookup.
Spamhaus DROP records carry their SBL ticket, whose details are viewable at
[check.spamhaus.org](https://check.spamhaus.org/) by IP, range, or ticket number —
so "why is this listed" can be answered with the upstream's own reference rather
than "a source we trust said so". It is deliberately absent from the plain-text
feeds, which firewalls parse.

## Safety rails (non-negotiable)

- **Allowlist last.** Applied after every other stage, from live upstreams: Cloudflare, Google Cloud, Googlebot, Bingbot, GitHub, plus static RFC1918/bogons and public resolvers. A failed allowlist fetch is a hard failure, not a warning.
- **CIDR width cap.** Reject prefixes wider than /22 (IPv4) or /48 (IPv6) unless from Spamhaus DROP. The IPv6 exemption is load-bearing, not incidental: DROPv6 legitimately publishes /29s and /32s because it lists whole criminal-controlled allocations, so every IPv6 entry wider than /48 in the feed is there on that exemption.
- **Churn guard.** A run that would add or remove more than 25% of the feed fails, opens an issue, and leaves the previous feed in place.
- **Redistribution flags enforced in code.** Sources marked `redistribute: false` inform scoring and never reach an emitter.
- **Provenance always.** No IP ships without a named source in `all.json`.
- **Staleness detection.** A source whose own evidence exceeds 30 days is damped and stops counting toward admission, so a dead upstream is never mistaken for a quiet internet. Past 90 days it is dropped entirely and does not return without a recorded review — see below.

## What the dashboard shows

**The IPv4 space as one strip.** 512 slices of 8.4 million addresses, log-scaled, lowest address on the left. It answers something the feed files cannot: how much of the internet we see activity in at all. Currently 405 of 512 slices. Multicast and reserved space is shaded so an empty tail is not mistaken for a broken chart.

**IPv6 gets structure, not a copy of the IPv4 charts.** The v6 high-confidence corpus comes from one source family, so a corroboration histogram or score distribution would mostly mirror one bar — the appearance of analysis with little substance. Those are suppressed where they carry no variance, and the page lists which ones and why, so a reader can tell "no signal" from "we did not look". What is shown instead is structural and clears the same `MIN_CELL` threshold used for named ASN cells: entries by prefix width, the /64 subnets each width actually reaches, which /12 of `2000::/3` the listings fall in, and adjacent prefixes under apparent common control. Adjacency is reported, never merged — merging would diverge from what Spamhaus published and destroy the per-entry listing reference.

**Reach, not entry count.** For IPv6 the bar beside each prefix width encodes address space reached rather than number of entries, which is why the most numerous row (/48, 33 entries) has the shortest bar and the least numerous (/29, 18 entries) carries 82% of the total. A feed that reports "94 entries" and stops has told an operator nothing about what applying it does.

**ASN analysis is IPv4-only,** because the `iptoasn.com` enrichment table is. That is now reported as its own figure rather than folded into an unexplained "unenriched" residual.

**There is no map, deliberately.** The country in an IP-to-ASN table is where the AS *number is registered* — for a hosting company that is where its paperwork lives, not where traffic came from. A chart headed "listed addresses by country" would put 19,000 addresses on Romania because M247 is registered there, and be the most confidently wrong thing on the page. Address space is the coordinate system this data actually has.

**Networks ranked by persistence, not volume.** Sorted by how many distinct days a network appeared, because individual addresses churn out within about a week: a big one-day number is an incident, a network seen on nine separate days is a pattern. Every row divides by the address space the ASN announces, which is what separates a disproportionately hostile small network from a merely enormous one — DigitalOcean at 716 address-days per million announced against ChinaNet at 18.

**30- and 60-day windows are real, not padded.** bruteforceblocker publishes about a month of dated history and ipthreat about ten days; both are preserved in `source_last_reported` and drive `feeds/asn-history.json`. Those dates deliberately do **not** touch `last_seen`, so upstream history cannot silently restate confidence scores. Windows shorter than the history available say so on the page.

Statistics are computed over **every** source, including those whose licences forbid republishing their addresses — a count is a derived fact, not an extract, so this is where GreenSnow and ThreatFox appear by name against a number. Two rules keep it that way, both enforced by tests: no individual address is ever emitted, and cells below 5 addresses fold into an unnamed bucket.

ASN data from [iptoasn.com](https://iptoasn.com/) (Public Domain, PDDL v1.0). No geography is published anywhere, including as a table column: the country in an IP-to-ASN table is a registration detail, not a location.

## Primary vs. non-commercial tier

Most public IP feeds that forbid something forbid *commercial use*, not redistribution. Those are two different restrictions, and treating them the same was costing real coverage.

| | Primary — `feeds/` | Non-commercial — `feeds/noncommercial/` |
|---|---|---|
| Licence | Source terms only; no commercial restriction | CC BY-NC-SA 4.0 |
| Use at work, or in a paid product | Yes | **No** |
| Published addresses (2026-11-23) | 12,210 | **20,000** |
| Extra sources published in full | — | Turris Sentinel, DShield |

If you are running a home lab, a personal server, a school or a charity, take the non-commercial tier: it sees substantially more (20,000 vs. 12,210 on 2026-11-23). If you are at a company or building anything anyone pays for, take the primary feed (or `feeds/clean/` if you need written, named permissive licences for every contributing source). The distinction is real, not a formality — `feeds/noncommercial/LICENSE.txt` states it plainly and every file in that directory leads with a banner.

The tier is built by a second scoring pass rather than by filtering the first, because which sources are publishable changes what counts as corroboration, which changes the confidence bands.

One rule in that second pass is not obvious: **CC BY-SA and CC BY-NC-SA cannot be combined in one file.** ShareAlike forbids applying additional terms to an adaptation, and NonCommercial is an additional term. So ipthreat.net data, which carries ShareAlike but not NonCommercial, is excluded from the non-commercial tier by `noncommercial_sources()`, with a test that asserts it never leaks in. See ADR-041.

## Where the data comes from

Every published file names its contributing sources and carries their terms in the header. Licence conclusions in `sources.yaml` quote the upstream text verbatim rather than paraphrasing it — a paraphrase is how we came to spend a week not republishing a feed that was always fine to republish, and to keep republishing two that were not (ADR-039, ADR-040).

Threat data provided by [IPThreat at https://ipthreat.net](https://ipthreat.net). Spamhaus DROP data is © The Spamhaus Project SLU and its attribution travels with the data as their terms require. The [Turris Sentinel](https://view.sentinel.turris.cz/) greylist is CC BY-NC-SA 4.0 and appears only in the non-commercial tier.

### How long an address stays listed

**Only while a source still reports it.** An address leaves the feed on the next run after its last source delists it — there is no independent retention window, and nothing is held for 30, 60 or 90 days.

This is deliberate. Around 86% of blocklisted addresses are short-lived offenders averaging about a week of activity, and dynamically allocated addresses are typically delisted upstream within three days ([AsiaCCS 2019](https://internetmaliciousactivity.github.io/submission/asiaccs2019_accepted_paper.pdf), [IMC 2020](https://www.isi.edu/people-mirkovic/wp-content/uploads/sites/52/2023/10/imc2020.pdf)). Holding entries longer mostly accumulates addresses that have since been reassigned to somebody innocent: reused addresses have been measured sitting in public blocklists for up to 44 days, affecting as many as 78 legitimate users. If you are going to drop traffic on this feed without reviewing it, that is the failure mode that matters.

What we do keep is history. `first_seen` survives delisting and re-listing, so a repeat offender is visible as one, and `ttl_days` lets a source's vote decay gracefully rather than vanish if that source misses a fetch (ADR-037).

---

## Repository layout (target)

```
xfeeds/
├── README.md
├── sources.yaml              # source registry — the only place feeds are configured
├── allowlist.txt
├── pyproject.toml / uv.lock
├── docs/DECISIONS.md         # architecture decision record
├── src/xfeeds/
│   ├── cli.py                # xfeeds run | validate | dashboard | explain <ip>
│   ├── collectors/           # plaintext, netset, json, spamhaus, abuseipdb, threatfox
│   ├── normalize.py
│   ├── score.py              # independence-class weighting
│   ├── filters.py            # allowlist, CIDR caps, redistribute flags
│   ├── emit/                 # txt, csv, json, stix, misp, nftables, ipset, cloudflare
│   └── report.py
├── tests/                    # recorded fixtures per source; no network in unit tests
├── feeds/                    # generated output — committed, served via Pages
├── legacy/IP_List            # original 2022 ThreatX SOC snapshot, frozen
└── .github/workflows/
    ├── update-feeds.yml      # cron */6h + workflow_dispatch
    ├── pages.yml             # publish feeds/ to GitHub Pages
    └── ci.yml                # ruff, mypy, pytest on PR
```

---

## Automation

`update-feeds.yml`:

- Triggers: hourly at `:17` and `workflow_dispatch`, entirely inside GitHub.
  Both use the same guard: at most four attempts per UTC calendar day and at
  least 5h30 between attempts, a 30-minute tolerance around the six-hour target.
- Steps: checkout latest main, restore dependencies/cache, evaluate guard, commit
  a quota reservation, then run the pipeline, commit feed output, and deploy Pages.
  A failed attempt still consumes its reserved slot; a rejected reservation push
  aborts before any feed is fetched. `force` bypasses churn only, not the guard.
- Secrets, all optional — absent keys degrade to unauthenticated sources rather than failing: `ABUSEIPDB_API_KEY`, `THREATFOX_AUTH_KEY`, `GREYNOISE_API_KEY`. All three are configured; GreyNoise is enrichment only and a failed lookup caps nothing (ADR-049).
- One concurrency group serializes refreshes without cancelling an active run.
- On failure or churn trip: open/update an issue with the run report.

The 6-hour cadence is set by the tightest external constraint: AbuseIPDB allows **5 blacklist calls/day** on the free tier, and Spamhaus requires automated fetches at least an hour apart.

AbuseIPDB [resets its APIv2 quota at 00:00 UTC](https://www.abuseipdb.com/faq.html),
not on a rolling 24-hour window. `feeds/refresh-attempts.json` persists the recent
attempt reservations so failed refreshes and lost caches cannot reset the guard.
The cap is on pipeline attempts, not individual HTTP retries inside a collector.
More trigger opportunities do not guarantee punctual refreshes: GitHub can still
delay or drop scheduled jobs. No external scheduler or paid monitor is required.

### How publishing actually reaches Pages

A push made with `GITHUB_TOKEN` [does not start another workflow](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow) — GitHub blocks that to prevent recursion. So the refresh commit can never trigger `pages.yml` by `push`, and there are three deliberate paths instead:

| Path | Trigger | Role |
|---|---|---|
| `update-feeds.yml` → `deploy-pages` | inside the refresh run | **Primary.** Publishes every scheduled refresh. |
| `pages.yml` | `workflow_run` on the producers completing | **Fallback.** Publishes if the primary failed or was cancelled. |
| `refresh-dashboard.yml` | push to `src/xfeeds/dashboard.py` or `insights.py` | Re-renders the page when the generator changes, then `pages.yml` publishes it. |

Both publishers share the `pages` concurrency group, so they can never deploy at once and land an older artifact last. `pages.yml` compares the committed `feeds/index.html` against the live one by hash and skips when consumers are already current, so the fallback costs nothing on a healthy run.

If `deploy-pages` fails, both publishers wait 30 seconds and try once more before failing the job. Its artifact lookup can briefly lag the upload: on 2026-11-20 both publishers failed within seconds of each other with "No artifacts named 'github-pages' were found" even though the artifact had uploaded (ADR-073), and on 2026-11-21 the refresh's own deploy failed the same way (ADR-074).

Why the fallback exists: on 2026-08-17 a refresh committed new feeds and its deploy job then died fetching an action from codeload (HTTP 429). `main` was fresh, Pages was a build behind, and nothing could retry until the next six-hourly run.

### Re-rendering the page without running the pipeline

```bash
uv run xfeeds dashboard
```

Rebuilds `feeds/index.html` and `feeds/lookup.json` from the feed files already on disk. No network access, and it spends none of the rationed AbuseIPDB budget that `xfeeds run` needs — so this is the way to pick up a presentation change.

### Watchdogs

Two workflows exist to make an unattended outage visible, because `update-feeds.yml`
cannot report on itself failing to run.

`heartbeat.yml` has a best-effort schedule every 6 hours at `:47`; GitHub can
delay execution. It checks committed `feeds/manifest.json` and the live Pages
manifest independently, classifying each as fresh, stale, invalid, or unreachable.
The freshness threshold remains 24 hours. Unknown age is never reported as a
stale age or as proof that deployment stopped.

Transient HTTP failures (408, 429, 500, 502, 503, 504) and transient network
errors get up to three attempts with 5s/10s backoff. Each request has a 10s
connection timeout, 30s total timeout, and 35s outer process deadline, bounding
request/backoff time to 120s. Permanent HTTP/TLS errors and successfully fetched
but invalid or stale manifests alert without retrying. Persistent failures still
fail the workflow; retries do not weaken the freshness gate.

The incident includes separate states and ages, every request attempt's HTTP
status/transport outcome, and recent refresh runs. A fresh repository with a
stale public manifest points to deployment or CDN propagation; an unreachable
public manifest means availability failed and its freshness is unknown.
One serialized incident is updated rather than duplicated and closes automatically
only when both manifests are valid and fresh. Existing legacy alerts are also
recognized and closed on recovery. See ADR-072.

`keepalive.yml` — weekly, and normally does nothing at all.

GitHub disables scheduled workflows in a public repository after 60 days without
repository activity. Healthy operation commits about four times a day, so that clock
never gets near expiring. The failure it guards against is the compounding one:
historically, `update-feeds.yml` committed only when a run succeeded, so a persistently
failing pipeline could stop committing and eventually have its schedule disabled, turning
"broken and retrying" into "broken and not even trying", which needs a manual
re-enable to recover from. v1.0.1 also commits quota reservations before attempts;
the heartbeat still measures the actual manifest, not those reservation commits.
If no commit has landed in 14 days, keepalive commits a
timestamp to `.github/keepalive.txt` and opens an issue making clear that it
protected the schedule and fixed nothing.

**What this does not cover.** Both are self-monitoring. If every scheduled workflow
in the repository were disabled, neither would run to tell you. `keepalive.yml`
makes that situation very unlikely rather than impossible. Genuine out-of-band
monitoring means something outside GitHub polling
`https://neilweitzel.github.io/xfeeds/manifest.json` and checking `generated_at`.

---

## Releases

Tagged releases and the change history live in [`CHANGELOG.md`](CHANGELOG.md).

Versions describe the **pipeline and its published contracts** — feed paths, record
schema, and manifest fields — not the feed contents, which are regenerated every six
hours. Feed URLs are stable and served from GitHub Pages, so pinning a tag does not
change what a consumer fetches; it only tells you which pipeline produced the
contracts you are integrating against.

`v1.0.0` is the first stable release, dated 2026-10-05. It promotes the rc.7
pipeline with the reporting-only correction in PR #55, observed unchanged since
2026-09-02. No source admission, scoring, expiry, or licensing behavior changes
as part of promotion. The release evidence and separately versioned operational
follow-up are recorded in [`docs/RELEASE_2026-10-05.md`](docs/RELEASE_2026-10-05.md).

`v1.0.1` is the current operational patch: GitHub-only scheduling hardening and
quarterly source reviews. It does not change source admission or scoring, and
does not claim the new scheduler completed the September burn-in.

`v1.1.0-rc.1` (2026-10-08) opens the v1.1.0 window. It admits six sources from the
October review (ReportedIP, jacobrakai, and Carpathian as admitting classes; Sblam
and SANS ISC `sources/attacks` as voting-only; ISC research-scanner labels as a
benign cap) and reports what every class contributes. `v1.1.0-rc.2` (2026-10-09)
applies the scanner caps to every published tier (ADR-071). `v1.1.0-rc.3`
(2026-10-30) hardens heartbeat retries and diagnoses (ADR-072). `v1.1.0-rc.4`
(2026-11-20) retries the Pages fallback deploy after an artifact-lookup miss
(ADR-073). `v1.1.0-rc.5` (2026-11-21) adds the same retry to the refresh's own
deploy job (ADR-074). The current candidate, `v1.1.0-rc.6` (2026-12-20), fixes
the SANS ISC request and the URL-scoped cache (ADR-075), adds operational source
reliability and retirement escalation (ADR-076), and retires Sblam (ADR-077). Per
the lifecycle policy, these changes restart the candidate window at the first
scheduled refresh on rc.6, not at a manual publish.
`v1.0.1` remains the stable release until v1.1.0 is promoted.

The promotion steps are enumerated in
[`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md).

### Consumer contract

`band` is authoritative for policy decisions: use `high` for your high-confidence
policy and `medium` for monitoring or your chosen lower-confidence policy.
`score` ranks evidence strength within a band; it is not a threshold across bands.
Do not replace the band with a rule such as `score >= 80`.

For example, an indicator admitted by two fresh redistributable classes can be
upgraded to `high` by a third, restricted class. Its numerical score can still be
lower than a `medium` indicator supported by two higher-weight classes. That
inversion is intentional: corroboration structure determines the band, while
weights and recency affect the score. Restricted evidence cannot admit a record
or expose its source identity in published records. See ADR-040 and ADR-053 in
[`docs/DECISIONS.md`](docs/DECISIONS.md).

---

## Roadmap

**Phase 2a — aggregation MVP** ✅ shipped
- [x] Source registry, collectors and parsers for every voting class
- [x] Live allowlist fetching, CIDR caps, `redistribute` enforcement
- [x] Independence-weighted scoring, recency decay, ageing with persisted state
- [x] All output formats, manifest, rolling history
- [x] Churn guard, run report, `xfeeds explain`
- [x] 6-hour scheduled refresh, self-committing, Pages dashboard
- [x] Offline test suite with recorded fixtures (52 at MVP; 381 tests as of 2026-11-23, no network access)

**Phase 2b — enrichment**
- [x] AbuseIPDB and ThreatFox collectors (quota-aware; keys configured)
- [ ] ASN and country annotation
- [x] GreyNoise benign-scanner capping over the whole published feed. RIOT itself is a paid add-on and is not obtainable — see ADR-049

**Phase 2c — enforcement integrations**
- [ ] Reference `fail2ban` action and Cloudflare IP Access Rules sync
- [ ] False-positive PR workflow against `allowlist.txt`
- [ ] Source health monitor with automatic issue filing

**Phase 3 — original telemetry**
- [ ] Honeypot collectors feeding xfeeds a first-party independence class,
      restoring the original-research character of the 2022 dataset without a
      commercial WAF.

## Non-goals

- Not a replacement for a commercial threat intel platform.
- IPs only in Phase 2 — no domains, URLs, or hashes.
- No paid data sources.
- No redistribution of any feed whose licence forbids it.
- No TAXII server.

---

## Contributing

Open an issue to propose a source — include URL, format, cadence, licence, and **what makes it independent of the existing classes**. A source that mirrors one already ingested adds no value and will be class-pinned rather than merged.

False-positive reports are triaged first. Include the IP, why it is legitimate, and observable evidence.

## Citation

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22045733.svg)](https://doi.org/10.5281/zenodo.22045733)

If xfeeds informs published work — a paper, a report, a talk, or another tool — please cite it. Machine-readable metadata lives in [`CITATION.cff`](CITATION.cff), so GitHub renders a **Cite this repository** button with pre-formatted APA and BibTeX in the sidebar.

Cite the **concept DOI** in prose; it always resolves to the latest published version:

> Weitzel, N. (2026). *xfeeds: an independence-aware public threat intelligence feed*. Zenodo. https://doi.org/10.5281/zenodo.22045733

Cite the **version DOI** where exact reproducibility matters: the stable
`v1.0.0` software archive is
[10.5281/zenodo.23163156](https://doi.org/10.5281/zenodo.23163156), published
2026-10-05 under the same concept DOI. It contains the exact tagged software,
excluding generated feeds, legacy data, and upstream-response fixture payloads.
Use the GitHub tag for the complete fixture-based test suite. The operational
patch `v1.0.1` is available as a GitHub release, not mislabeled as that archive.

If you are citing feed *contents* rather than the pipeline, cite the `generated_at` timestamp from the relevant [`feeds/manifest.json`](feeds/manifest.json) as well — feeds are regenerated every six hours and are not themselves versioned by tag.

See [`docs/CITABILITY.md`](docs/CITABILITY.md) for the archival plan and [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) for the v1.0.0 promotion procedure.

## License

**Code: MIT** — see [`LICENSE`](LICENSE).

**Feed data is licensed separately and per tier**, because upstream source terms are not uniform and cannot be relicensed by aggregation:

| Tier | Path | Terms |
|---|---|---|
| Primary | `feeds/` | Compiled from every usable public source, including publishers that grant no explicit reuse licence. Provided as-is; absence of a prohibition is not a grant. |
| Clean provenance | `feeds/clean/` | Only sources with a written, named licence affirmatively permitting redistribution including commercial use. Smaller by design. Per-source terms in [`feeds/clean/LICENSE.txt`](feeds/clean/LICENSE.txt). |
| Non-commercial | `feeds/noncommercial/` | CC BY-NC-SA 4.0 share-alike material, republished under the same licence in a separately marked tier. See [`feeds/noncommercial/LICENSE.txt`](feeds/noncommercial/LICENSE.txt). |

Upstream licences are recorded per-source in `sources.yaml` and in every `feeds/manifest.json`. Feeds derived from Spamhaus DROP carry Spamhaus attribution as required. If your use needs to survive a legal review, use `feeds/clean/`.

### How licence ambiguity is handled

Several sources publish freely and say nothing about reuse; a few say two things that do not quite agree. The policy is to **read each licence as written, record that reading, and publish on it** — not to hold data back pending correspondence, and not to assume a grant that was never made.

Three safeguards sit underneath that, and none of them depend on interpretation:

- `redistribute: false` is enforced in code with a test, not in documentation.
- Publishing an address requires two independent classes we are permitted to republish, so a restricted source can never put one into a feed.
- `feeds/clean/` contains only sources with a written, named grant — for anyone who cannot rely on a reading.

**If you maintain a source and disagree with how we have read your licence**, [open an issue](https://github.com/neilweitzel/xfeeds/issues) or a pull request and it will be actioned. Removal or restriction on request, no argument. That line appears in the header of every published feed file, because the publisher is the person most likely to disagree and least likely to be reading this page. See ADR-060.
