"""Operational source reliability: is an upstream still answering us (ADR-076)?

Freshness (``freshness.py``, ADR-052/053/059) asks whether a source's *evidence*
is current. This module asks a different question: whether the *upstream* still
answers with something usable. The two are kept apart on purpose. A source can
answer every run with frozen data (fresh transport, stale evidence), or be
current whenever it answers but answer one run in five (fresh evidence,
unreliable transport). Neither answer may change the other's verdict, and
nothing here changes scoring: a failed fetch already contributes nothing to the
run it failed in.

What this module adds is memory. A single run report says "HTTP 502" and forgets
it by the next run, so a provider that has been dead for a month looked the same
as one that blipped once. The per-run outcomes appended to ``feeds/history.json``
are reduced here to a stage per source, from ``healthy`` to
``retirement_eligible``. A stage is a recommendation to a maintainer, never an
action: nothing in the pipeline disables, retires, or reactivates a source.

Only *contact* counts. A run that never asked the upstream (not configured yet,
no API key, the min-interval shortcut, or the source is already expired) is not
an observation, because counting it either way would let a quiet scheduler or a
courtesy cache decide a provider's fate.
"""

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from xfeeds.models import Registry

POLICY = "ADR-076"
RELIABILITY_PATH = "source-reliability.json"
"""Written into the feeds directory beside ``history.json``, which it is derived from."""

USABLE = frozenset({"ok", "stale"})
"""Outcomes where the upstream answered and the parser got records.

Stale counts as usable on purpose: the upstream answered. Whether its evidence
may vote is freshness's question, already answered elsewhere.
"""
UNUSABLE = frozenset({"failed", "empty"})
"""Outcomes where the upstream was asked and nothing usable came back."""
HELD = "held"
"""The min-interval shortcut answered from the cache. Not an observation."""
UNKNOWN = "unknown"
"""Our own manifest entry was unreadable. Not an observation: a defect on our side
must not count against an upstream."""

# Continuous-outage stages. Each is reached only when the streak has lasted that
# long *between contacts* (first to latest unusable answer, never "now"), and
# has at least that many unusable attempts on that many distinct UTC dates. Time
# alone never advances a stage: a source that is not being contacted (no key,
# the interval cache, a scheduler outage) stays where its last contact left it.
STREAK_STAGES: tuple[tuple[str, timedelta, int, int], ...] = (
    # (stage, minimum span, minimum attempts, minimum UTC dates)
    ("incident", timedelta(hours=24), 2, 1),
    ("persistent", timedelta(hours=72), 3, 2),
    ("upstream_review", timedelta(days=7), 8, 4),
    ("retirement_watch", timedelta(days=14), 15, 8),
    ("retirement_eligible", timedelta(days=30), 30, 15),
    ("retirement_overdue", timedelta(days=60), 60, 30),
)
"""The floors stop sparse or interrupted history from passing as a long outage.

At the production cadence (about 2.4 completed runs a day) every floor is met
several times over by a real, continuous outage, so they only bite on gaps.
"""
NOT_CONTACTED_AFTER = timedelta(days=2)
"""Past this, the assessment says the source has not been contacted lately."""


# Rolling-availability thresholds, for providers that flap. A single success
# resets a streak, so a source that works once a fortnight would otherwise never
# be reviewed.
WINDOW_DAYS = (7, 30, 60)
WINDOW_MIN_OBSERVATIONS = {7: 14, 30: 60, 60: 120}
WINDOW_MIN_DAY_FRACTION = 0.5
"""Observations must fall on at least this share of the window's days."""
MIN_EPISODES = 2
"""Separate outages a window must contain before its rate can set a stage."""
REVIEW_BELOW_7D = 0.90
DEGRADED_BELOW_30D = 0.80
WATCH_BELOW_30D = 0.50
ELIGIBLE_BELOW_60D = 0.50
"""Rates judge flapping only (see ``Window.rate_applies``). There is deliberately
no faster rate-based path: an expedited retirement (an announced shutdown, a
withdrawn licence) is a maintainer's decision on evidence, not a number."""

# Recovery. One good answer after an outage is a candidate, not a recovery.
RECOVERED_MIN_USABLE = 4
RECOVERED_MIN_SPAN = timedelta(hours=18)

STAGES = (
    "healthy",
    "degraded",
    "recurring",
    "recovering",
    "reliability_review",
    "incident",
    "persistent",
    "degraded_reliability",
    "upstream_review",
    "retirement_watch",
    "retirement_eligible",
    "retirement_overdue",
)
"""Ordered from least to most severe. A source reports its most severe stage."""

ESCALATED = frozenset(
    {
        "upstream_review",
        "degraded_reliability",
        "retirement_watch",
        "retirement_eligible",
        "retirement_overdue",
    }
)
"""Stages that need a maintainer, and so open a tracking issue (ADR-076)."""


def outcome(entry: Mapping[str, Any]) -> str:
    """Reduce one run's manifest entry for a source to a reliability outcome.

    ``expired`` and ``skipped`` pass through unchanged and are excluded later.
    The interval shortcut becomes ``held`` whatever the status says, because a
    run that did not ask the upstream cannot say whether it would have answered.
    """
    if "status" not in entry:
        return UNKNOWN
    status = str(entry["status"])
    if status in {"expired", "skipped"}:
        return status
    if entry.get("skipped_by_interval"):
        return HELD
    return status


def outcomes_for_history(source_status: Mapping[str, Mapping[str, Any]]) -> dict[str, str]:
    """The per-source map appended to each ``feeds/history.json`` entry."""
    return {
        name: outcome(entry) if isinstance(entry, Mapping) else UNKNOWN
        for name, entry in sorted(source_status.items())
    }


@dataclass(frozen=True)
class Observation:
    at: datetime
    usable: bool
    status: str


@dataclass
class Window:
    days: int
    observations: int = 0
    usable: int = 0
    days_observed: int = 0
    covered: bool = False
    """The source was already being observed when the window opened.

    Without this, a source admitted a fortnight before it died would be judged
    on a 60-day rate after about 16 days, earlier than the 30 days a continuous
    outage needs.
    """
    episodes: int = 0
    """Separate runs of unusable answers inside the window."""

    @property
    def sufficient(self) -> bool:
        """Enough contact, spread widely enough, to judge a rate on."""
        return self.observations >= WINDOW_MIN_OBSERVATIONS[self.days] and (
            self.days_observed >= math.ceil(self.days * WINDOW_MIN_DAY_FRACTION)
        )

    @property
    def rate_applies(self) -> bool:
        """Whether this window's rate may set a stage.

        The rate path exists for flapping, which means at least two separate
        outages. One continuous outage is the streak path's to judge, and once it
        recovers the recovery rules decide when it is over; a rate dragged down
        by that same outage would otherwise hold a recovered source under review
        for weeks.
        """
        return self.sufficient and self.covered and self.episodes >= MIN_EPISODES

    @property
    def availability(self) -> float | None:
        if not self.observations:
            return None
        return self.usable / self.observations

    def as_dict(self) -> dict[str, Any]:
        rate = self.availability
        return {
            "observations": self.observations,
            "usable": self.usable,
            "days_observed": self.days_observed,
            "availability": None if rate is None else round(rate, 4),
            "sufficient": self.sufficient,
            "covered": self.covered,
            "episodes": self.episodes,
            "rate_applies": self.rate_applies,
        }


@dataclass
class Assessment:
    """One source's operational reliability, as of one run."""

    source: str
    stage: str = "healthy"
    basis: str = ""
    """The reason that decided ``stage``; the others are context."""
    reasons: list[str] = field(default_factory=list)
    last_status: str | None = None
    last_observed_at: datetime | None = None
    last_usable_at: datetime | None = None
    failing_since: datetime | None = None
    consecutive_unusable: int = 0
    unusable_dates: int = 0
    windows: dict[int, Window] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        def iso(value: datetime | None) -> str | None:
            return value.isoformat() if value else None

        return {
            "stage": self.stage,
            "escalated": self.stage in ESCALATED,
            "basis": self.basis,
            "reasons": list(self.reasons),
            "last_status": self.last_status,
            "last_observed_at": iso(self.last_observed_at),
            "last_usable_at": iso(self.last_usable_at),
            "failing_since": iso(self.failing_since),
            "consecutive_unusable": self.consecutive_unusable,
            "unusable_utc_dates": self.unusable_dates,
            "windows": {f"{d}d": w.as_dict() for d, w in sorted(self.windows.items())},
        }


def _parse(stamp: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(stamp))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def observations_by_source(history: Iterable[Mapping[str, Any]]) -> dict[str, list[Observation]]:
    """Every run that asked each upstream, oldest first.

    Entries without ``source_status`` predate ADR-076 and were not backfilled;
    they are skipped rather than guessed at. Duplicate timestamps (a re-run that
    rewrote its own entry) are collapsed to the last one seen.
    """
    by_time: dict[datetime, Mapping[str, Any]] = {}
    for entry in history:
        if not isinstance(entry, Mapping):
            continue
        when = _parse(entry.get("generated_at"))
        statuses = entry.get("source_status")
        if when is None or not isinstance(statuses, Mapping):
            continue
        by_time[when] = statuses

    result: dict[str, list[Observation]] = {}
    for when in sorted(by_time):
        for name, status in by_time[when].items():
            status = str(status)
            if status not in USABLE and status not in UNUSABLE:
                continue
            result.setdefault(str(name), []).append(
                Observation(at=when, usable=status in USABLE, status=status)
            )
    return result


def _rank(stage: str) -> int:
    return STAGES.index(stage)


def _streak_stage(streak: list[Observation]) -> tuple[str, str]:
    """The stage an unbroken run of unusable answers has earned, and any shortfall.

    Span is measured between the first and last contact in the run, never to
    ``now``, so time with no contact at all (a scheduler outage, a removed
    key, an interval cache) cannot advance a stage.
    """
    dates = len({o.at.date() for o in streak})
    span = streak[-1].at - streak[0].at
    stage = "degraded" if len(streak) == 1 else "recurring"
    for name, after, min_attempts, min_dates in STREAK_STAGES:
        if span < after:
            break
        if len(streak) < min_attempts or dates < min_dates:
            return stage, (
                f"unusable across {span.total_seconds() / 86400:.1f} days of contact, but "
                f"only {len(streak)} attempts on {dates} UTC dates; {name} needs "
                f"{min_attempts} attempts on {min_dates} dates"
            )
        stage = name
    return stage, ""


def assess(source: str, observations: list[Observation], now: datetime) -> Assessment:
    """Decide one source's stage from its observation history.

    Deterministic for a given history and ``now``. Two independent paths are
    evaluated and the more severe wins: an unbroken streak of unusable answers,
    and rolling availability for sources that recover just often enough to
    reset a streak.
    """
    result = Assessment(source=source)
    if not observations:
        result.basis = "no completed run has contacted this upstream yet"
        result.reasons.append(result.basis)
        return result

    last = observations[-1]
    result.last_status = last.status
    result.last_observed_at = last.at
    usable_times = [o.at for o in observations if o.usable]
    result.last_usable_at = usable_times[-1] if usable_times else None

    # ---- path 1: the current unbroken streak ------------------------------
    streak: list[Observation] = []
    for obs in reversed(observations):
        if obs.usable:
            break
        streak.append(obs)
    streak.reverse()
    stage = "healthy"
    basis = ""
    if streak:
        result.failing_since = streak[0].at
        result.consecutive_unusable = len(streak)
        result.unusable_dates = len({o.at.date() for o in streak})
        span = streak[-1].at - streak[0].at
        days = span.total_seconds() / 86400
        stage, shortfall = _streak_stage(streak)
        if shortfall:
            result.reasons.append(shortfall)
        basis = (
            f"{len(streak)} consecutive unusable answers ({last.status}) from "
            f"{streak[0].at.isoformat()} to {streak[-1].at.isoformat()} "
            f"({days:.1f} days, {result.unusable_dates} UTC dates)"
        )
        result.reasons.append(basis)
    else:
        # A recovery is only closed once it has held. The streak that preceded
        # the current run of good answers decides whether there was an incident.
        good: list[Observation] = []
        for obs in reversed(observations):
            if not obs.usable:
                break
            good.append(obs)
        good.reverse()
        before = observations[: len(observations) - len(good)]
        prior: list[Observation] = []
        for obs in reversed(before):
            if obs.usable:
                break
            prior.append(obs)
        prior.reverse()
        if prior and _rank(_streak_stage(prior)[0]) >= _rank("incident"):
            span = good[-1].at - good[0].at
            if len(good) < RECOVERED_MIN_USABLE or span < RECOVERED_MIN_SPAN:
                stage = "recovering"
                basis = (
                    f"answering again since {good[0].at.isoformat()} after an outage "
                    f"from {prior[0].at.isoformat()}; recovery closes after "
                    f"{RECOVERED_MIN_USABLE} usable answers spanning "
                    f"{RECOVERED_MIN_SPAN.total_seconds() / 3600:.0f}h"
                )
                result.reasons.append(basis)

    if now - last.at > NOT_CONTACTED_AFTER:
        result.reasons.append(
            f"not contacted since {last.at.isoformat()}; the stage is as of that contact"
        )

    # ---- path 2: rolling availability -------------------------------------
    for days in WINDOW_DAYS:
        start = now - timedelta(days=days)
        inside = [o for o in observations if start < o.at <= now]
        episodes = sum(
            1 for i, o in enumerate(inside) if not o.usable and (i == 0 or inside[i - 1].usable)
        )
        result.windows[days] = Window(
            days=days,
            observations=len(inside),
            usable=sum(1 for o in inside if o.usable),
            days_observed=len({o.at.date() for o in inside}),
            covered=observations[0].at <= start,
            episodes=episodes,
        )

    def rate_stage(days: int, below: float, name: str) -> tuple[str, str] | None:
        window = result.windows[days]
        rate = window.availability
        if window.rate_applies and rate is not None and rate < below:
            reason = (
                f"{days}-day availability {rate:.0%} ({window.usable}/{window.observations}) "
                f"is below {below:.0%}"
            )
            result.reasons.append(reason)
            return name, reason
        return None

    candidates = [
        rate_stage(7, REVIEW_BELOW_7D, "reliability_review"),
        rate_stage(30, DEGRADED_BELOW_30D, "degraded_reliability"),
        rate_stage(30, WATCH_BELOW_30D, "retirement_watch"),
        rate_stage(60, ELIGIBLE_BELOW_60D, "retirement_eligible"),
    ]
    for candidate in candidates:
        if candidate is not None and _rank(candidate[0]) > _rank(stage):
            stage, basis = candidate

    result.stage = stage
    result.basis = basis
    return result


def build_reliability(
    history: Iterable[Mapping[str, Any]],
    registry: Registry,
    expired: Iterable[str],
    now: datetime,
) -> dict[str, Any]:
    """The ``feeds/source-reliability.json`` document for one run.

    Only enabled sources that are not expired are assessed. A retired source is
    not fetched, and an expired one is governed by ADR-059 and its reactivation
    review; neither is a reliability question.
    """
    excluded = set(expired)
    observed = observations_by_source(history)
    sources: dict[str, Any] = {}
    for config in sorted(registry.sources, key=lambda s: s.name):
        if not config.enabled or config.dormant or config.name in excluded:
            continue
        sources[config.name] = assess(config.name, observed.get(config.name, []), now).as_dict()
    return {
        "policy": POLICY,
        "generated_at": now.isoformat(),
        "escalated": sorted(name for name, a in sources.items() if a["escalated"]),
        "sources": sources,
    }


def report_lines(document: Mapping[str, Any]) -> list[str]:
    """Run-report lines for every source past a single blip.

    ``degraded`` (one bad answer) is left to the existing per-source line; this
    only speaks once there is a pattern.
    """
    lines: list[str] = []
    quiet = {"healthy", "degraded"}
    for name, item in sorted(document.get("sources", {}).items()):
        if item["stage"] in quiet:
            continue
        marker = "escalated" if item["escalated"] else "watching"
        lines.append(f"{name}: {item['stage']} [{marker}] {item['basis']}".rstrip())
    return lines
