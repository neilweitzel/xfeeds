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


def test_one_second_before_thirty_days_is_not_yet_eligible() -> None:
    observations = failing_since(30)
    start = observations[56].at  # first failure
    assert assess("s", observations, start + timedelta(days=30) - timedelta(seconds=1)).stage == (
        "retirement_watch"
    )
    assert assess("s", observations, start + timedelta(days=30)).stage == "retirement_eligible"


def test_a_scheduler_gap_cannot_manufacture_a_month_of_outage() -> None:
    """Two failures 31 days apart are two observations, not an outage."""
    observations = [
        Observation(NOW - timedelta(days=40), True, "ok"),
        Observation(NOW - timedelta(days=31), False, "failed"),
        Observation(NOW, False, "failed"),
    ]
    result = assess("s", observations, NOW)
    assert result.stage == "retirement_watch"
    assert result.stage not in {"retirement_eligible", "retirement_overdue"}
    assert any("eligibility needs" in r for r in result.reasons)


def test_eligibility_needs_enough_distinct_utc_dates_not_just_attempts() -> None:
    """Forty failures crammed into two days, then silence, are not a month of evidence."""
    first = NOW - timedelta(days=31)
    observations = [Observation(first - timedelta(days=1), True, "ok")]
    observations += series(first, 40, timedelta(hours=1), False)
    observations.append(Observation(NOW, False, "failed"))
    result = assess("s", observations, NOW)
    assert result.unusable_dates < 15
    assert result.stage == "retirement_watch"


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
    tmp_path: Path, sources: dict[str, Any], issues: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    document = {
        "policy": "ADR-076",
        "generated_at": "2026-12-20T01:54:31+00:00",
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
  paginate: async () => input.issues,
  rest: { issues: {
    listForRepo: () => {},
    create: record('create'), update: record('update'), createComment: record('comment'),
  } },
};
const context = { repo: { owner: 'o', repo: 'r' }, serverUrl: 'https://github.com', runId: 1 };
const core = { notice: () => {}, warning: () => {}, setFailed: msg => calls.push({ name: 'failed', msg }) };
require(process.argv[1])({ github, context, core, document: input.document })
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
    return calls


TITLE = "xfeeds: source reliability review: "


def _issue(number: int, name: str, stage: str) -> dict[str, Any]:
    return {
        "number": number,
        "title": TITLE + name,
        "body": f"<!-- xfeeds-reliability-stage: {stage} -->\nold",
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
    assert "<!-- xfeeds-reliability-stage: retirement_eligible -->" in calls[0]["body"]


def test_watching_stages_do_not_open_issues(tmp_path: Path) -> None:
    sources = {name: _item(name) for name in ("incident", "persistent", "recovering")}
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


def test_issue_stays_open_while_recovering_and_closes_once_recovery_holds(tmp_path: Path) -> None:
    recovering = escalate(tmp_path, {"x": _item("recovering")}, [_issue(5, "x", "upstream_review")])
    assert all(c.get("state") != "closed" for c in recovering)

    healed = escalate(tmp_path, {"x": _item("healthy")}, [_issue(5, "x", "recovering")])
    assert [c["name"] for c in healed] == ["comment", "update"]
    assert healed[1]["state"] == "closed"


def test_retired_source_issue_closes_and_unrelated_issues_are_untouched(tmp_path: Path) -> None:
    issues = [
        _issue(5, "gone", "retirement_eligible"),
        {"number": 6, "title": "xfeeds: heartbeat health check failed", "body": ""},
        {**_issue(7, "pr", "retirement_eligible"), "pull_request": {}},
    ]
    calls = escalate(tmp_path, {"live": _item("healthy")}, issues)
    assert {c["issue_number"] for c in calls} == {5}
    assert calls[-1]["state"] == "closed"
    assert "no longer assessed" in calls[0]["body"]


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
