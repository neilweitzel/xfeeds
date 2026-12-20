"""Operational source reliability and its retirement escalation (ADR-076).

The risk-bearing failure modes are the ones that would retire a working source
or keep a dead one: counting runs that never contacted the upstream, letting a
scheduler gap stand in for a month of outage, letting one lucky answer erase a
pattern, and letting a reporting error stop a feed from publishing.
"""

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from pytest_httpx import HTTPXMock

from xfeeds.emit import append_history
from xfeeds.models import DefaultsConfig, Registry, SourceConfig
from xfeeds.reliability import (
    ESCALATED,
    STAGES,
    Observation,
    assess,
    build_reliability,
    observations_by_source,
    outcome,
    outcomes_for_history,
    report_lines,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 20, 3, 0, tzinfo=UTC)


def series(
    start: datetime, count: int, every: timedelta, usable: bool, status: str | None = None
) -> list[Observation]:
    label = status or ("ok" if usable else "failed")
    return [Observation(at=start + every * i, usable=usable, status=label) for i in range(count)]


def failing_since(days: float, runs_per_day: int = 4) -> list[Observation]:
    """A healthy fortnight, then an unbroken outage of ``days`` ending at NOW."""
    every = timedelta(hours=24 / runs_per_day)
    outage_start = NOW - timedelta(days=days)
    healthy = series(outage_start - timedelta(days=14), 14 * runs_per_day, every, True)
    count = int(days * runs_per_day) + 1
    return healthy + series(outage_start, count, every, False)


# --------------------------------------------------------------------------
# What counts as contact.
# --------------------------------------------------------------------------


def test_outcome_mapping_excludes_runs_that_never_asked_the_upstream() -> None:
    assert outcome({"status": "ok", "skipped_by_interval": False}) == "ok"
    assert outcome({"status": "ok", "skipped_by_interval": True}) == "held"
    # No cached body inside the interval is our own courtesy, not an outage.
    assert outcome({"status": "failed", "skipped_by_interval": True}) == "held"
    assert outcome({"status": "expired", "skipped_by_interval": True}) == "expired"
    assert outcome({"status": "skipped"}) == "skipped"
    assert outcome({"status": "empty"}) == "empty"


def test_our_own_unreadable_entry_never_counts_against_an_upstream() -> None:
    assert outcome({"records": 0}) == "unknown"
    assert outcomes_for_history({"a": "garbage", "b": {"status": "failed"}}) == {  # type: ignore[dict-item]
        "a": "unknown",
        "b": "failed",
    }
    history = [
        {"generated_at": "2026-12-19T00:00:00+00:00", "source_status": {"a": "unknown"}},
        {"generated_at": "2026-12-20T00:00:00+00:00", "source_status": {"a": "ok"}},
    ]
    assert [o.status for o in observations_by_source(history)["a"]] == ["ok"]


def test_history_entries_record_each_sources_outcome(tmp_path: Path) -> None:
    manifest = {
        "generated_at": "2026-12-20T01:54:31+00:00",
        "counts": {"published": 1, "high": 1, "medium": 0},
        "deltas": {"added": 0, "removed": 0},
        "sources": {
            "b": {"status": "failed", "records": 0, "skipped_by_interval": False},
            "a": {"status": "ok", "records": 5, "skipped_by_interval": True},
        },
    }
    entry = append_history(tmp_path / "history.json", manifest)[-1]
    assert entry["source_status"] == {"a": "held", "b": "failed"}
    assert list(entry["source_status"]) == ["a", "b"]


def test_held_skipped_expired_and_missing_entries_are_not_observations() -> None:
    history: list[dict[str, Any]] = [
        {"generated_at": "2026-12-01T00:00:00+00:00", "source_status": {"s": "failed"}},
        {"generated_at": "2026-12-02T00:00:00+00:00", "source_status": {"s": "held"}},
        {"generated_at": "2026-12-03T00:00:00+00:00", "source_status": {"s": "skipped"}},
        {"generated_at": "2026-12-04T00:00:00+00:00", "source_status": {"s": "expired"}},
        {"generated_at": "2026-12-05T00:00:00+00:00", "sources_ok": 1},  # pre-ADR-076
        {"generated_at": "not a date", "source_status": {"s": "ok"}},
        {"generated_at": "2026-12-06T00:00:00+00:00", "source_status": {"s": "failed"}},
    ]
    observed = observations_by_source(history)["s"]
    assert [o.status for o in observed] == ["failed", "failed"]


def test_a_rewritten_run_is_counted_once() -> None:
    history = [
        {"generated_at": "2026-12-01T00:00:00+00:00", "source_status": {"s": "failed"}},
        {"generated_at": "2026-12-01T00:00:00+00:00", "source_status": {"s": "ok"}},
    ]
    observed = observations_by_source(history)["s"]
    assert [o.status for o in observed] == ["ok"]


# --------------------------------------------------------------------------
# The continuous-outage path and its boundaries.
# --------------------------------------------------------------------------


def test_no_contact_yet_is_healthy_and_says_why() -> None:
    result = assess("s", [], NOW)
    assert result.stage == "healthy"
    assert "no completed run" in result.basis


@pytest.mark.parametrize(
    ("days", "stage"),
    [
        (0.0, "degraded"),
        (0.5, "recurring"),
        (1.0, "incident"),
        (3.0, "persistent"),
        (7.0, "upstream_review"),
        (14.0, "retirement_watch"),
        (30.0, "retirement_eligible"),
        (60.0, "retirement_overdue"),
    ],
)
def test_streak_stages_at_each_threshold(days: float, stage: str) -> None:
    assert assess("s", failing_since(days), NOW).stage == stage


def test_one_second_short_of_thirty_days_of_contact_is_not_yet_eligible() -> None:
    def streak(span: timedelta) -> list[Observation]:
        start = NOW - span
        failures = series(start, 121, span / 120, False)
        return [Observation(start - timedelta(days=1), True, "ok"), *failures]

    short = assess("s", streak(timedelta(days=30) - timedelta(seconds=1)), NOW)
    assert short.stage == "retirement_watch"
    assert assess("s", streak(timedelta(days=30)), NOW).stage == "retirement_eligible"


def test_time_alone_never_advances_a_stage() -> None:
    """S1: two failures, then no contact at all (key removed, interval cache, outage)."""
    start = NOW - timedelta(days=40)
    observations = [
        Observation(start - timedelta(days=1), True, "ok"),
        Observation(start, False, "failed"),
        Observation(start + timedelta(hours=6), False, "failed"),
    ]
    for later in (timedelta(days=2), timedelta(days=8), timedelta(days=40)):
        result = assess("s", observations, start + later)
        assert result.stage == "recurring", later
    assert any("not contacted since" in r for r in assess("s", observations, NOW).reasons)


def test_a_scheduler_gap_cannot_manufacture_a_long_outage() -> None:
    """S4: two failures, a 20-day gap with no runs, then one failure."""
    start = NOW - timedelta(days=20, hours=6)
    observations = [
        Observation(start - timedelta(days=1), True, "ok"),
        Observation(start, False, "failed"),
        Observation(start + timedelta(hours=6), False, "failed"),
        Observation(NOW, False, "failed"),
    ]
    result = assess("s", observations, NOW)
    assert result.stage == "persistent"
    assert result.stage not in ESCALATED


def test_two_failures_a_month_apart_are_not_an_outage() -> None:
    observations = [
        Observation(NOW - timedelta(days=40), True, "ok"),
        Observation(NOW - timedelta(days=31), False, "failed"),
        Observation(NOW, False, "failed"),
    ]
    assert assess("s", observations, NOW).stage == "incident"


def test_many_attempts_on_few_dates_are_not_a_month_of_evidence() -> None:
    first = NOW - timedelta(days=31)
    observations = [Observation(first - timedelta(days=1), True, "ok")]
    observations += series(first, 40, timedelta(hours=1), False)
    observations.append(Observation(NOW, False, "failed"))
    result = assess("s", observations, NOW)
    assert result.unusable_dates == 3
    assert result.stage == "persistent"


def _floor_streak(span: timedelta, attempts: int, dates: int) -> list[Observation]:
    """Unusable attempts: ``span`` from first to last, on exactly ``dates`` UTC dates."""
    t0 = datetime(2026, 9, 1, 1, 0, tzinfo=UTC)
    last = t0 + span
    gap = (last.date() - t0.date()).days
    assert 2 <= dates <= gap + 1 and attempts >= dates
    times = [t0, last] + [t0 + timedelta(days=k) for k in range(1, dates - 1)]
    times += [t0 + timedelta(minutes=k) for k in range(1, attempts - dates + 1)]
    failures = [Observation(at, False, "failed") for at in sorted(times)]
    assert len({o.at.date() for o in failures}) == dates and len(failures) == attempts
    return [Observation(t0 - timedelta(days=1), True, "ok"), *failures]


# The documented policy (source-lifecycle.md), written out rather than imported,
# so that a change to the code's table cannot pass its own test.
DOCUMENTED_FLOORS = (
    ("incident", timedelta(hours=24), 2, 1),
    ("persistent", timedelta(hours=72), 3, 2),
    ("upstream_review", timedelta(days=7), 8, 4),
    ("retirement_watch", timedelta(days=14), 15, 8),
    ("retirement_eligible", timedelta(days=30), 30, 15),
    ("retirement_overdue", timedelta(days=60), 60, 30),
)


@pytest.mark.parametrize("index", range(len(DOCUMENTED_FLOORS)))
def test_every_streak_floor_is_exact(index: int) -> None:
    """Each stage at its span, attempt, and date floors, and one short of each."""
    name, span, attempts, dates = DOCUMENTED_FLOORS[index]
    previous = DOCUMENTED_FLOORS[index - 1][0] if index else "recurring"
    dates = max(dates, 2)  # any span of 24 hours or more touches two UTC dates

    def stage(s: timedelta, a: int, d: int) -> str:
        observations = _floor_streak(s, a, d)
        return assess("s", observations, observations[-1].at).stage

    assert stage(span, attempts, dates) == name
    assert stage(span - timedelta(seconds=1), attempts, dates) == previous
    if attempts - 1 >= dates:
        assert stage(span, attempts - 1, dates) == previous
    if dates - 1 >= 2:
        assert stage(span, attempts, dates - 1) == previous


def test_a_twenty_four_hour_streak_always_spans_two_dates() -> None:
    """Why the incident date floor of 1 cannot bind: there is no one-date case to test."""
    start = datetime(2026, 9, 1, 0, 0, tzinfo=UTC)
    assert (start + timedelta(hours=24)).date() != start.date()


def test_lapsed_contact_is_reported_after_exactly_two_days() -> None:
    observations = [Observation(NOW, True, "ok"), Observation(NOW + timedelta(hours=1), False, "x")]
    last = observations[-1].at

    def reasons(after: timedelta) -> list[str]:
        return assess("s", observations, last + after).reasons

    assert not any("not contacted since" in r for r in reasons(timedelta(days=2)))
    assert any("not contacted since" in r for r in reasons(timedelta(days=2, seconds=1)))


def _spread(dates: int, per_date: int, span_days: int = 30) -> list[Observation]:
    """Unusable attempts on exactly ``dates`` UTC dates across ``span_days``."""
    start = datetime(2026, 11, 1, 1, 0, tzinfo=UTC)
    offsets = {0, span_days} | {round(i * span_days / (dates - 1)) for i in range(1, dates - 1)}
    days = sorted(offsets)
    assert len(days) == dates
    observations = [Observation(start - timedelta(days=1), True, "ok")]
    for day in days:
        observations += series(start + timedelta(days=day), per_date, timedelta(hours=1), False)
    return observations


def test_eligibility_attempt_floor_is_exactly_thirty() -> None:
    start = NOW - timedelta(days=31)
    for attempts, stage in ((29, "retirement_watch"), (30, "retirement_eligible")):
        failures = series(start, attempts, timedelta(days=31) / (attempts - 1), False)
        observations = [Observation(start - timedelta(days=1), True, "ok"), *failures]
        result = assess("s", observations, failures[-1].at)
        assert failures[-1].at - failures[0].at > timedelta(days=30)
        assert result.unusable_dates >= 15
        assert result.consecutive_unusable == attempts
        assert result.stage == stage, attempts


def test_eligibility_date_floor_is_exactly_fifteen() -> None:
    for dates, stage in ((14, "retirement_watch"), (15, "retirement_eligible")):
        observations = _spread(dates, per_date=3)
        result = assess("s", observations, observations[-1].at)
        assert result.unusable_dates == dates
        assert result.stage == stage, dates


def test_empty_answers_count_as_unusable() -> None:
    observations = series(NOW - timedelta(days=2), 9, timedelta(hours=6), False, "empty")
    assert assess("s", observations, NOW).stage == "incident"


def test_stale_answers_count_as_usable() -> None:
    """Freshness decides whether stale evidence votes; the upstream still answered."""
    observations = series(NOW - timedelta(days=40), 160, timedelta(hours=6), True, "stale")
    assert assess("s", observations, NOW).stage == "healthy"


# --------------------------------------------------------------------------
# Recovery and flapping.
# --------------------------------------------------------------------------


def test_one_answer_after_an_outage_is_recovering_not_healthy() -> None:
    observations = failing_since(5)[:-1] + [Observation(NOW, True, "ok")]
    result = assess("s", observations, NOW)
    assert result.stage == "recovering"
    assert result.stage not in ESCALATED


def test_recovery_closes_after_four_answers_spanning_eighteen_hours() -> None:
    outage = failing_since(5)
    good = series(NOW + timedelta(hours=6), 4, timedelta(hours=6), True)
    assert assess("s", outage + good[:3], good[2].at).stage == "recovering"
    assert assess("s", outage + good, good[3].at).stage == "healthy"


def test_four_quick_answers_are_not_enough_without_eighteen_hours() -> None:
    outage = failing_since(5)
    good = series(NOW + timedelta(hours=1), 4, timedelta(hours=1), True)
    assert assess("s", outage + good, good[-1].at).stage == "recovering"


def test_recovery_boundaries_are_exact() -> None:
    outage = failing_since(5)
    after = outage[-1].at
    three = series(after + timedelta(hours=9), 3, timedelta(hours=9), True)
    assert assess("s", outage + three, three[-1].at).stage == "recovering"

    def four(span: timedelta) -> list[Observation]:
        return series(after + timedelta(hours=1), 4, span / 3, True)

    short = four(timedelta(hours=18) - timedelta(minutes=1))
    assert assess("s", outage + short, short[-1].at).stage == "recovering"
    held = four(timedelta(hours=18))
    assert assess("s", outage + held, held[-1].at).stage == "healthy"


def test_an_outage_shorter_than_a_day_needs_no_recovery_period() -> None:
    def outage(length: timedelta) -> list[Observation]:
        start = NOW - timedelta(hours=1) - length
        return [
            Observation(start - timedelta(hours=6), True, "ok"),
            Observation(start, False, "failed"),
            Observation(start + length, False, "failed"),
            Observation(NOW, True, "ok"),
        ]

    assert assess("s", outage(timedelta(hours=23)), NOW).stage == "healthy"
    assert assess("s", outage(timedelta(hours=24)), NOW).stage == "recovering"


def _windowed(
    days: int,
    total: int,
    unusable: int,
    *,
    observed_days: int | None = None,
    alternate: bool = False,
) -> list[Observation]:
    """A covered window of ``days`` holding ``total`` contacts, ``unusable`` of them bad.

    The bad answers form two separate outages, so the rate path applies, and
    neither outage is long enough to move the streak path past ``recurring``.
    The last contact is usable, so the streak path is not in play at all.
    ``observed_days`` confines contact to exactly that many UTC dates, ending
    on NOW's date. ``alternate`` spreads the bad answers evenly instead.
    """
    end = NOW - timedelta(minutes=1)
    if observed_days is None:
        start = NOW - timedelta(days=days) + timedelta(minutes=1)
    else:
        first_date = NOW.date() - timedelta(days=observed_days - 1)
        start = datetime.combine(first_date, datetime.min.time(), UTC) + timedelta(minutes=30)
    step = (end - start) / (total - 1)
    flags = [True] * total
    if alternate:
        bad = list(range(0, total - 1, 2))
        bad += [i for i in range(1, total - 1, 2)][: max(0, unusable - len(bad))]
        for i in bad[:unusable]:
            flags[i] = False
    else:
        first = unusable // 2
        for i in range(first):
            flags[1 + i] = False
        for i in range(unusable - first):
            flags[total // 2 + i] = False
    assert flags[-1] and flags.count(False) == unusable
    prefix = series(NOW - timedelta(days=days + 20), 10, timedelta(days=1), True)
    inside = [
        Observation(start + step * i, ok, "ok" if ok else "failed") for i, ok in enumerate(flags)
    ]
    return prefix + inside


def test_seven_day_rate_boundary_is_strictly_below_ninety_percent() -> None:
    at_boundary = assess("s", _windowed(7, 20, 2), NOW)
    assert at_boundary.windows[7].availability == 0.9
    assert at_boundary.stage != "reliability_review"
    assert assess("s", _windowed(7, 20, 3), NOW).stage == "reliability_review"


def test_seven_day_window_needs_fourteen_contacts_on_four_days() -> None:
    thirteen = assess("s", _windowed(7, 13, 4), NOW)
    assert not thirteen.windows[7].sufficient
    assert thirteen.stage != "reliability_review"
    assert assess("s", _windowed(7, 14, 4), NOW).stage == "reliability_review"

    three_days = assess("s", _windowed(7, 14, 4, observed_days=3), NOW)
    assert three_days.windows[7].days_observed == 3
    assert not three_days.windows[7].sufficient
    four_days = assess("s", _windowed(7, 14, 4, observed_days=4), NOW)
    assert four_days.windows[7].days_observed == 4
    assert four_days.windows[7].sufficient


def test_thirty_day_watch_boundary_is_strictly_below_half() -> None:
    half = assess("s", _windowed(30, 60, 30), NOW)
    assert half.windows[30].availability == 0.5
    assert half.stage == "degraded_reliability"
    assert assess("s", _windowed(30, 60, 31), NOW).stage == "retirement_watch"


def test_sixty_day_eligibility_boundary_is_strictly_below_half() -> None:
    half = assess("s", _windowed(60, 120, 60, alternate=True), NOW)
    assert half.windows[60].availability == 0.5
    assert half.windows[30].availability == 0.5
    assert half.stage == "degraded_reliability"
    below = assess("s", _windowed(60, 120, 61, alternate=True), NOW)
    assert below.windows[30].availability == 0.5
    assert below.stage == "retirement_eligible"


def test_window_start_is_exclusive_and_coverage_includes_it() -> None:
    start = NOW - timedelta(days=30)
    observations = [Observation(start, False, "failed"), Observation(NOW, True, "ok")]
    window = assess("s", observations, NOW).windows[30]
    assert window.covered
    assert window.observations == 1
    later = [Observation(start + timedelta(seconds=1), False, "failed"), observations[1]]
    window = assess("s", later, NOW).windows[30]
    assert not window.covered
    assert window.observations == 2


def test_a_window_is_covered_only_if_contact_began_before_it_opened() -> None:
    observations = _windowed(30, 60, 31)[10:]
    result = assess("s", observations, NOW)
    assert not result.windows[30].covered
    assert result.stage != "retirement_watch"


def test_a_flapping_source_is_reviewed_even_though_its_streak_keeps_resetting() -> None:
    """Fails three runs in four for sixty days: no streak is long, the rate is."""
    observations = []
    for i in range(250):
        at = NOW - timedelta(hours=6) * (249 - i)
        observations.append(Observation(at, i % 4 == 0, "ok" if i % 4 == 0 else "failed"))
    observations[-1] = Observation(NOW, True, "ok")
    result = assess("s", observations, NOW)
    assert result.consecutive_unusable == 0
    assert result.stage == "retirement_eligible"
    assert "60-day availability" in result.basis


def test_rates_are_not_judged_on_too_little_contact() -> None:
    observations = [Observation(NOW - timedelta(days=d), d % 2 == 0, "x") for d in range(10)]
    result = assess("s", observations, NOW)
    assert not result.windows[30].sufficient
    assert result.stage not in ESCALATED


def test_rate_path_does_not_beat_the_streak_path_on_a_clean_outage() -> None:
    """Healthy, then dead: both paths reach retirement at about thirty days, not sooner."""
    for days in (20, 25, 29):
        observations = failing_since(days, runs_per_day=4)
        healthy = series(observations[0].at - timedelta(days=60), 240, timedelta(hours=6), True)
        assert assess("s", healthy + observations, NOW).stage not in {
            "retirement_eligible",
            "retirement_overdue",
        }


def test_a_young_source_that_dies_waits_the_full_thirty_days() -> None:
    """Admitted a fortnight before it died: no window is covered, the streak decides."""
    observations = failing_since(29)
    result = assess("s", observations, NOW)
    assert not result.windows[60].covered
    assert result.stage == "retirement_watch"
    assert assess("s", failing_since(31), NOW).stage == "retirement_eligible"


def test_a_recovered_single_outage_is_not_held_under_review_by_its_own_rate() -> None:
    """Ten days down, then four good answers over a day: closed, not degraded_reliability."""
    every = timedelta(hours=6)
    healthy = series(NOW - timedelta(days=90), 4 * 70, every, True)
    outage = series(healthy[-1].at + every, 40, every, False)
    good = series(outage[-1].at + every, 5, every, True)
    observations = healthy + outage + good
    result = assess("s", observations, good[-1].at)
    assert result.windows[30].episodes == 1
    assert result.windows[30].availability is not None
    assert result.windows[30].availability < 0.80
    assert result.stage == "healthy"


def test_a_second_outage_in_the_window_lets_the_rate_judge() -> None:
    every = timedelta(hours=6)
    healthy = series(NOW - timedelta(days=90), 4 * 62, every, True)
    first = series(healthy[-1].at + every, 32, every, False)
    gap = series(first[-1].at + every, 8, every, True)
    second = series(gap[-1].at + every, 4, every, False)
    back = series(second[-1].at + every, 5, every, True)
    observations = healthy + first + gap + second + back
    result = assess("s", observations, back[-1].at)
    assert result.windows[30].episodes == 2
    assert result.stage == "degraded_reliability"
    assert result.stage in ESCALATED


def test_stages_are_ordered_and_escalated_stages_exist() -> None:
    assert len(set(STAGES)) == len(STAGES)
    assert ESCALATED <= set(STAGES)


# --------------------------------------------------------------------------
# The document and its scope.
# --------------------------------------------------------------------------


def _src(name: str, **kwargs: Any) -> SourceConfig:
    fields: dict[str, Any] = {
        "name": name,
        "url": f"https://{name}.example/l.txt",
        "parser": "plain_text",
        "independence_class": name,
        "weight": 0.5,
    }
    return SourceConfig.model_validate(fields | kwargs)


def _history(days: float, *names: str) -> list[dict[str, Any]]:
    entries = []
    for obs in failing_since(days):
        status = "ok" if obs.usable else "failed"
        entries.append(
            {"generated_at": obs.at.isoformat(), "source_status": dict.fromkeys(names, status)}
        )
    return entries


def test_retired_dormant_and_expired_sources_are_not_assessed() -> None:
    registry = Registry(
        version=1,
        defaults=DefaultsConfig(),
        sources=[
            _src("live"),
            _src("retired", enabled=False),
            _src("dormant", dormant=True),
            _src("clock_expired"),
        ],
        allowlist_sources=[],
    )
    history = _history(31, "live", "retired", "dormant", "clock_expired")
    document = build_reliability(history, registry, {"clock_expired"}, NOW)
    assert list(document["sources"]) == ["live"]
    assert document["escalated"] == ["live"]
    assert document["sources"]["live"]["stage"] == "retirement_eligible"


def test_document_is_deterministic_and_round_trips() -> None:
    registry = Registry(
        version=1, defaults=DefaultsConfig(), sources=[_src("a"), _src("b")], allowlist_sources=[]
    )
    history = _history(8, "a", "b")
    one = json.dumps(build_reliability(history, registry, set(), NOW), sort_keys=True)
    two = json.dumps(build_reliability(history, registry, set(), NOW), sort_keys=True)
    assert one == two
    assert json.loads(one)["policy"] == "ADR-076"


def test_report_lines_speak_only_once_there_is_a_pattern() -> None:
    document = {
        "sources": {
            "quiet": {"stage": "healthy", "escalated": False, "basis": ""},
            "blip": {"stage": "degraded", "escalated": False, "basis": "1 bad"},
            "watch": {"stage": "incident", "escalated": False, "basis": "2 bad"},
            "act": {"stage": "retirement_eligible", "escalated": True, "basis": "dead"},
        }
    }
    assert report_lines(document) == [
        "act: retirement_eligible [escalated] dead",
        "watch: incident [watching] 2 bad",
    ]


def test_outcomes_for_history_is_sorted() -> None:
    assert list(outcomes_for_history({"z": {"status": "ok"}, "a": {"status": "ok"}})) == ["a", "z"]


# --------------------------------------------------------------------------
# Through the real pipeline.
# --------------------------------------------------------------------------


def _run(
    httpx_mock: HTTPXMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Any, Path]:
    from xfeeds.pipeline import run

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GREYNOISE_API_KEY", raising=False)
    registry = Registry(
        version=1,
        defaults=DefaultsConfig(retries=1),
        sources=[_src("good"), _src("bad")],
        allowlist_sources=[],
    )
    httpx_mock.add_response(url="https://good.example/l.txt", content=b"45.33.1.1\n")
    httpx_mock.add_response(url="https://bad.example/l.txt", status_code=502)
    httpx_mock.add_response(
        url="https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz", status_code=404, is_optional=True
    )
    feeds = tmp_path / "feeds"
    return run(registry, feeds_dir=feeds), feeds


def test_a_run_records_outcomes_and_writes_the_assessment(
    httpx_mock: HTTPXMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, feeds = _run(httpx_mock, tmp_path, monkeypatch)
    history = json.loads((feeds / "history.json").read_text())
    assert history[-1]["source_status"] == {"bad": "failed", "good": "ok"}
    document = json.loads((feeds / "source-reliability.json").read_text())
    assert document["sources"]["bad"]["stage"] == "degraded"
    assert document["sources"]["good"]["stage"] == "healthy"
    manifest = json.loads((feeds / "manifest.json").read_text())
    assert manifest["sources"]["bad"]["skipped_by_interval"] is False
    # A single blip stays on the per-source line; no reliability line yet.
    assert "~ reliability" not in (feeds / "run-report.txt").read_text()
    assert report.reliability == []


def test_a_reliability_failure_never_stops_publication(
    httpx_mock: HTTPXMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object, **__: object) -> dict[str, Any]:
        raise ValueError("corrupt history")

    monkeypatch.setattr("xfeeds.pipeline.build_reliability", broken)
    _, feeds = _run(httpx_mock, tmp_path, monkeypatch)
    assert (feeds / "manifest.json").exists()
    assert (feeds / "run-report.txt").exists()
    assert not (feeds / "source-reliability.json").exists()


# --------------------------------------------------------------------------
# The backfill reads the run reports the pipeline actually writes.
# --------------------------------------------------------------------------


def _backfill_module() -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "backfill_source_status", ROOT / "scripts" / "backfill_source_status.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_backfill_parses_a_report_produced_by_run_report_summary() -> None:
    from xfeeds.pipeline import RunReport

    report = RunReport(
        generated_at=datetime(2026, 12, 20, 1, 54, 31, 439532, tzinfo=UTC),
        source_status={
            "a": {"status": "ok", "records": 10, "error": None},
            "b": {"status": "failed", "records": 0, "error": "HTTP 502"},
            "c": {"status": "empty", "records": 0, "error": None},
            "d": {"status": "stale", "records": 3, "error": None},
            "e": {"status": "expired", "records": 0, "error": None},
            "f": {"status": "skipped", "records": 0, "error": "KEY is not set"},
        },
        warnings=["b: HTTP 502"],
        reliability=["b: incident [watching] 3 bad"],
    )
    parsed = _backfill_module().parse_run_report(report.summary())
    assert parsed == (
        "2026-12-20T01:54:31.439532+00:00",
        {"a": "ok", "b": "failed", "c": "empty", "d": "stale", "e": "expired", "f": "skipped"},
    )


def test_backfill_refuses_a_report_it_cannot_read_and_never_overwrites() -> None:
    module = _backfill_module()
    assert module.parse_run_report("xfeeds run 2026-12-20T00:00:00+00:00\n    a  mystery\n") is None
    assert module.parse_run_report("garbage") is None
    history: list[dict[str, Any]] = [
        {"generated_at": "t1"},
        {"generated_at": "t2", "source_status": {"a": "ok"}},
        {"generated_at": "t3"},
    ]
    filled = module.backfill(history, {"t1": {"a": "failed"}, "t2": {"a": "failed"}})
    assert filled == 1
    assert history[0]["source_status"] == {"a": "failed"}
    assert history[1]["source_status"] == {"a": "ok"}
    assert "source_status" not in history[2]


# --------------------------------------------------------------------------
# Escalation issues: the exact Actions module against a recording API double.
# --------------------------------------------------------------------------


def _item(stage: str, escalated: bool | None = None) -> dict[str, Any]:
    return {
        "stage": stage,
        "escalated": stage in ESCALATED if escalated is None else escalated,
        "basis": f"basis for {stage}",
        "reasons": [f"basis for {stage}", "context"],
        "last_status": "failed",
        "last_observed_at": "2026-12-20T01:54:31+00:00",
        "last_usable_at": "2026-11-19T03:23:12+00:00",
        "failing_since": "2026-11-19T12:59:43+00:00",
        "consecutive_unusable": 71,
        "unusable_utc_dates": 32,
        "windows": {
            "7d": {
                "observations": 17,
                "usable": 0,
                "days_observed": 8,
                "availability": 0.0,
                "sufficient": True,
                "covered": True,
                "episodes": 1,
                "rate_applies": False,
            }
        },
    }


def escalate(
    tmp_path: Path,
    sources: dict[str, Any],
    issues: list[dict[str, Any]],
    generated_at: str = "2026-12-20T01:54:31+00:00",
) -> list[dict[str, Any]]:
    document = {
        "policy": "ADR-076",
        "generated_at": generated_at,
        "escalated": sorted(n for n, i in sources.items() if i["escalated"]),
        "sources": sources,
    }
    (tmp_path / "input.json").write_text(json.dumps({"document": document, "issues": issues}))
    script = """
const fs = require('fs');
const input = JSON.parse(fs.readFileSync('input.json', 'utf8'));
const calls = [];
const record = name => async args => { calls.push({ name, ...args }); };
const github = {
  paginate: async (_fn, params) => {
    calls.push({ name: 'list', state: params.state, labels: params.labels });
    return input.issues;
  },
  rest: { issues: {
    listForRepo: () => {},
    create: record('create'), update: record('update'), createComment: record('comment'),
    removeLabel: async ({ issue_number, name }) => {
      calls.push({ name: 'unlabel', issue_number, label: name });
    },
  } },
};
const context = { repo: { owner: 'o', repo: 'r' }, serverUrl: 'https://github.com', runId: 1 };
const core = {
  notice: () => {},
  warning: msg => calls.push({ name: 'warning', msg }),
  setFailed: msg => calls.push({ name: 'failed', msg }),
};
const now = Date.parse('2026-12-20T03:00:00Z');
require(process.argv[1])({ github, context, core, document: input.document, now })
  .then(() => console.log(JSON.stringify(calls)))
  .catch(err => { console.error(err); process.exitCode = 1; });
"""
    result = subprocess.run(
        ["node", "-e", script, str(ROOT / ".github/scripts/source-reliability.cjs")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    calls: list[dict[str, Any]] = json.loads(result.stdout)
    listed = calls.pop(0) if calls and calls[0]["name"] == "list" else None
    if listed is not None:
        assert listed == {"name": "list", "state": "all", "labels": "automated"}
    return calls


TITLE = "xfeeds: source reliability review: "


def _issue(
    number: int,
    name: str,
    stage: str,
    state: str = "open",
    labels: tuple[str, ...] = ("automated",),
    title: str | None = None,
) -> dict[str, Any]:
    return {
        "number": number,
        "state": state,
        "labels": [{"name": label} for label in labels],
        "title": title if title is not None else TITLE + name,
        "body": f"<!-- xfeeds-reliability: source={name} stage={stage} -->\nold",
    }


def test_escalated_source_opens_one_labelled_issue_with_a_disposition(tmp_path: Path) -> None:
    calls = escalate(
        tmp_path,
        {"sblam": _item("retirement_eligible"), "fine": _item("healthy")},
        [],
    )
    assert [c["name"] for c in calls] == ["create"]
    assert calls[0]["title"] == TITLE + "sblam"
    assert calls[0]["labels"] == ["automated"]
    assert "A disposition is required" in calls[0]["body"]
    assert "<!-- xfeeds-reliability: source=sblam stage=retirement_eligible -->" in calls[0]["body"]


def test_watching_stages_do_not_open_issues(tmp_path: Path) -> None:
    sources = {name: _item(name) for name in ("incident", "persistent", "recovering", "degraded")}
    assert escalate(tmp_path, sources, []) == []


def test_same_stage_updates_silently_and_a_new_stage_comments(tmp_path: Path) -> None:
    same = escalate(tmp_path, {"x": _item("upstream_review")}, [_issue(5, "x", "upstream_review")])
    assert [c["name"] for c in same] == ["update"]
    assert "state" not in same[0]

    moved = escalate(
        tmp_path, {"x": _item("retirement_watch")}, [_issue(5, "x", "upstream_review")]
    )
    assert [c["name"] for c in moved] == ["update", "comment"]
    assert "upstream_review -> **retirement_watch**" in moved[1]["body"]


def test_issue_closes_only_when_healthy(tmp_path: Path) -> None:
    for stage in ("recovering", "degraded", "recurring", "incident"):
        calls = escalate(tmp_path, {"x": _item(stage)}, [_issue(5, "x", "upstream_review")])
        assert all(c.get("state") != "closed" for c in calls), stage

    healed = escalate(tmp_path, {"x": _item("healthy")}, [_issue(5, "x", "recovering")])
    assert [c["name"] for c in healed] == ["comment", "update"]
    assert healed[1]["state"] == "closed"


def test_retired_source_issue_closes_and_unrelated_issues_are_untouched(tmp_path: Path) -> None:
    issues = [
        _issue(5, "gone", "retirement_eligible"),
        {
            "number": 6,
            "state": "open",
            "title": "xfeeds: heartbeat health check failed",
            "body": "",
        },
        {**_issue(7, "pr", "retirement_eligible"), "pull_request": {}},
        _issue(8, "old", "retirement_eligible", state="closed"),
    ]
    calls = escalate(tmp_path, {"live": _item("healthy")}, issues)
    assert {c["issue_number"] for c in calls} == {5}
    assert calls[-1]["state"] == "closed"
    assert "no longer assessed" in calls[0]["body"]


def test_duplicate_open_issues_are_closed_into_the_oldest(tmp_path: Path) -> None:
    issues = [_issue(9, "x", "upstream_review"), _issue(4, "x", "upstream_review")]
    calls = escalate(tmp_path, {"x": _item("upstream_review")}, issues)
    assert calls[0] == {**calls[0], "name": "comment", "issue_number": 9}
    assert "Duplicate of #4" in calls[0]["body"]
    assert calls[1] == {**calls[1], "name": "update", "issue_number": 9, "state": "closed"}
    assert all(c["issue_number"] in {4, 9} for c in calls)
    assert calls[-1]["issue_number"] == 4 and "state" not in calls[-1]


def test_a_retitled_issue_is_still_found_by_its_marker(tmp_path: Path) -> None:
    renamed = _issue(5, "x", "upstream_review", title="Carpathian outage, waiting on vendor")
    calls = escalate(tmp_path, {"x": _item("upstream_review")}, [renamed])
    assert [c["name"] for c in calls] == ["update"]
    assert calls[0]["issue_number"] == 5


def test_a_closed_issue_is_reopened_instead_of_duplicated(tmp_path: Path) -> None:
    issues = [_issue(3, "x", "healthy", state="closed"), _issue(5, "x", "healthy", state="closed")]
    calls = escalate(tmp_path, {"x": _item("upstream_review")}, issues)
    assert [c["name"] for c in calls] == ["update", "comment"]
    assert calls[0]["issue_number"] == 5 and calls[0]["state"] == "open"
    assert "Reopened" in calls[1]["body"]


def test_a_recorded_exception_keeps_the_issue_closed(tmp_path: Path) -> None:
    excepted = _issue(
        5,
        "x",
        "retirement_eligible",
        state="closed",
        labels=("automated", "reliability-exception"),
    )
    excepted["closed_at"] = "2026-11-21T03:00:01Z"  # 29 days, 23:59:59 before NOW
    assert escalate(tmp_path, {"x": _item("retirement_eligible")}, [excepted]) == []

    moved = escalate(tmp_path, {"x": _item("retirement_overdue")}, [excepted])
    assert [c["name"] for c in moved] == ["update", "comment"]
    assert all("state" not in c for c in moved)
    assert "exception" in moved[1]["body"]


def test_an_exception_expires_after_thirty_days(tmp_path: Path) -> None:
    excepted = _issue(
        5,
        "x",
        "retirement_eligible",
        state="closed",
        labels=("automated", "reliability-exception"),
    )
    excepted["closed_at"] = "2026-11-20T02:59:59Z"
    calls = escalate(tmp_path, {"x": _item("retirement_eligible")}, [excepted])
    assert [c["name"] for c in calls] == ["unlabel", "update", "comment"]
    assert calls[0] == {"name": "unlabel", "issue_number": 5, "label": "reliability-exception"}
    assert calls[1]["state"] == "open"
    assert "Exception expired" in calls[2]["body"]

    # An expired exception on a source that is no longer escalated is left alone.
    assert (
        escalate(tmp_path, {"x": _item("retirement_eligible", escalated=False)}, [excepted]) == []
    )


def test_exception_and_staleness_limits_are_exact(tmp_path: Path) -> None:
    excepted = _issue(
        5, "x", "retirement_eligible", state="closed", labels=("automated", "reliability-exception")
    )
    excepted["closed_at"] = "2026-11-20T03:00:00Z"  # exactly 30 days before NOW
    assert escalate(tmp_path, {"x": _item("retirement_eligible")}, [excepted]) == []
    del excepted["closed_at"]  # no record of when it was granted: treat as expired
    calls = escalate(tmp_path, {"x": _item("retirement_eligible")}, [excepted])
    assert [c["name"] for c in calls] == ["unlabel", "update", "comment"]

    exactly = escalate(tmp_path, {"x": _item("upstream_review")}, [], "2026-12-18T03:00:00+00:00")
    assert [c["name"] for c in exactly] == ["create"]
    over = escalate(tmp_path, {"x": _item("upstream_review")}, [], "2026-12-18T02:59:59+00:00")
    assert [c["name"] for c in over] == ["warning"]


def test_an_issue_without_a_marker_is_found_by_its_title(tmp_path: Path) -> None:
    legacy = {**_issue(5, "x", "upstream_review"), "body": "hand-edited, marker removed"}
    calls = escalate(tmp_path, {"x": _item("upstream_review")}, [legacy])
    assert [c["name"] for c in calls] == ["update", "comment"]
    assert all(c["issue_number"] == 5 for c in calls)
    assert "unknown -> **upstream_review**" in calls[1]["body"]


def test_an_old_assessment_is_not_acted_on(tmp_path: Path) -> None:
    calls = escalate(
        tmp_path,
        {"x": _item("retirement_eligible")},
        [],
        generated_at="2026-12-17T00:00:00+00:00",
    )
    assert [c["name"] for c in calls] == ["warning"]


def test_reliability_job_is_separate_from_the_heartbeat_and_cannot_mask_it() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/heartbeat.yml").read_text())
    jobs = workflow["jobs"]
    assert set(jobs) == {"heartbeat", "reliability"}
    job = jobs["reliability"]
    assert "needs" not in job and "continue-on-error" not in job
    checkout, step = job["steps"]
    assert checkout["with"]["ref"] == "main"
    assert "feeds/source-reliability.json" in step["with"]["script"]
    assert "./.github/scripts/source-reliability.cjs" in step["with"]["script"]
    assert all("if" not in s and "continue-on-error" not in s for s in job["steps"])
