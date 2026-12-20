"""Dated source URLs and the URL-scoped HTTP cache (ADR-075).

SANS ISC's undated ``sources/attacks`` endpoint answers for the current UTC day,
which is an empty JSON array for the first hours after midnight. Twelve
production runs between admission and 2026-12-20 recorded ``dshield_attacks`` as
empty, every one between 00:02 and 05:02 UTC. The fix asks for the last
completed UTC day instead, which moves the URL once a day, so the cache - keyed
by source name - must stop treating a body or validator from yesterday's URL as
today's.

The risk-bearing cases are the ways an old URL's data could come back under a
new URL: conditional-request validators, a 304, the min-interval shortcut, and
a stale-fallback body.
"""

import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError
from pytest_httpx import HTTPXMock

from xfeeds.collectors import base, fetch_source
from xfeeds.config import load_registry
from xfeeds.freshness import FreshnessLedger
from xfeeds.models import DefaultsConfig, Registry, SourceConfig, url_placeholders
from xfeeds.pipeline import collect_all

DEFAULTS = DefaultsConfig()
FIXTURES = Path(__file__).parent / "fixtures" / "sources"
DATED = "https://isc.sans.edu/api/sources/attacks/10000/{previous_utc_day}?json"


def _source(url: str = DATED, **kwargs: object) -> SourceConfig:
    fields: dict[str, object] = {
        "name": "dated",
        "url": url,
        "parser": "plain_text",
        "independence_class": "dated",
        "weight": 0.5,
    }
    return SourceConfig.model_validate(fields | kwargs)


@pytest.fixture
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "sources"
    monkeypatch.setattr(base, "CACHE_DIR", directory)
    return directory


# --------------------------------------------------------------------------
# Placeholder resolution and validation.
# --------------------------------------------------------------------------


def test_previous_utc_day_is_the_day_before_the_run_date() -> None:
    url = _source().resolve_url(None, datetime(2026, 12, 20, tzinfo=UTC))
    assert url == "https://isc.sans.edu/api/sources/attacks/10000/2026-12-19?json"


def test_previous_utc_day_crosses_month_and_year_boundaries() -> None:
    source = _source()
    assert source.resolve_url(None, datetime(2027, 1, 1, tzinfo=UTC)).endswith("/2026-12-31?json")
    assert source.resolve_url(None, datetime(2028, 3, 1, tzinfo=UTC)).endswith("/2028-02-29?json")


def test_resolution_uses_the_run_date_not_the_wall_clock() -> None:
    """A run that starts at 23:59 and fetches at 00:01 must not change its URL."""
    late = datetime(2026, 12, 19, 23, 59, 59, tzinfo=UTC)
    assert _source().resolve_url(None, late).endswith("/2026-12-18?json")


def test_url_without_placeholders_is_returned_unchanged() -> None:
    plain = "https://example.com/list.txt?json"
    assert _source(plain).resolve_url(None, datetime(2026, 12, 20, tzinfo=UTC)) == plain


def test_level_placeholder_still_resolves() -> None:
    source = _source("https://example.com/levels/{level}.txt", levels=[3, 4])
    assert source.resolve_url(4, datetime(2026, 12, 20, tzinfo=UTC)).endswith("/4.txt")


def _registry(*sources: SourceConfig) -> Registry:
    return Registry(version=1, defaults=DEFAULTS, sources=list(sources), allowlist_sources=[])


def test_registry_rejects_an_unknown_placeholder() -> None:
    with pytest.raises(ValidationError, match="unknown placeholder"):
        _registry(_source("https://example.com/{today}.txt"))


def test_registry_rejects_level_without_levels_and_levels_without_level() -> None:
    with pytest.raises(ValidationError, match="if and only if"):
        _registry(_source("https://example.com/{level}.txt"))
    with pytest.raises(ValidationError, match="if and only if"):
        _registry(_source("https://example.com/list.txt", levels=[3]))


def test_placeholder_parser_matches_the_formatter() -> None:
    assert url_placeholders(DATED) == {"previous_utc_day"}
    assert url_placeholders("https://example.com/a.txt") == set()


def test_real_registry_requests_a_completed_day_for_dshield_attacks() -> None:
    """The committed config is what production fetches, so pin it here."""
    registry = load_registry(Path("sources.yaml"))
    attacks = next(s for s in registry.sources if s.name == "dshield_attacks")
    assert attacks.resolve_url(None, datetime(2026, 12, 20, tzinfo=UTC)) == (
        "https://isc.sans.edu/api/sources/attacks/10000/2026-12-19?json"
    )
    # Rows from the requested day must survive the per-row age limit all day.
    assert attacks.max_row_age_days is not None and attacks.max_row_age_days >= 1


# --------------------------------------------------------------------------
# The cache is scoped to the URL that filled it.
# --------------------------------------------------------------------------


def _meta(cache: Path, source: SourceConfig) -> dict[str, object]:
    meta_path, _ = base._cache_paths(source)
    loaded: dict[str, object] = json.loads(meta_path.read_text(encoding="utf-8"))
    return loaded


def test_validators_are_sent_only_to_the_url_that_issued_them(
    httpx_mock: HTTPXMock, cache: Path
) -> None:
    monday = _source("https://example.com/2026-12-19.txt")
    tuesday = _source("https://example.com/2026-12-20.txt")
    httpx_mock.add_response(
        url=monday.url,
        content=b"1.2.3.4\n",
        headers={"ETag": '"mon"', "Last-Modified": "Sat, 19 Dec 2026 23:00:00 GMT"},
    )
    httpx_mock.add_response(url=tuesday.url, content=b"5.6.7.8\n")
    httpx_mock.add_response(url=tuesday.url, status_code=304)

    assert fetch_source(monday, DEFAULTS).content == b"1.2.3.4\n"
    assert _meta(cache, monday)["url"] == monday.url

    fresh = fetch_source(tuesday, DEFAULTS)
    assert fresh.content == b"5.6.7.8\n"
    first_tuesday = httpx_mock.get_requests()[1]
    assert "if-none-match" not in first_tuesday.headers
    assert "if-modified-since" not in first_tuesday.headers
    # Monday's validators must not survive into Tuesday's entry: Tuesday sent none.
    assert "etag" not in _meta(cache, tuesday)
    assert "last_modified" not in _meta(cache, tuesday)

    # Same URL again: still no validators to send, so the request is unconditional.
    again = fetch_source(tuesday, DEFAULTS)
    assert again.success is True and again.content == b"5.6.7.8\n"
    assert "if-none-match" not in httpx_mock.get_requests()[2].headers


def test_validators_are_still_sent_to_the_same_url(httpx_mock: HTTPXMock, cache: Path) -> None:
    source = _source("https://example.com/static.txt")
    httpx_mock.add_response(content=b"1.2.3.4\n", headers={"ETag": '"v1"'})
    httpx_mock.add_response(status_code=304)
    fetch_source(source, DEFAULTS)
    result = fetch_source(source, DEFAULTS)
    assert result.success is True and result.not_modified is True
    assert result.content == b"1.2.3.4\n"
    assert httpx_mock.get_requests()[1].headers["if-none-match"] == '"v1"'


def test_min_interval_never_serves_another_urls_body(httpx_mock: HTTPXMock, cache: Path) -> None:
    """At midnight the URL changes inside the interval: fetch, do not substitute."""
    yesterday = _source("https://example.com/2026-12-18.txt", min_interval_seconds=3600)
    today = _source("https://example.com/2026-12-19.txt", min_interval_seconds=3600)
    httpx_mock.add_response(url=yesterday.url, content=b"1.2.3.4\n")
    httpx_mock.add_response(url=today.url, content=b"5.6.7.8\n")

    fetch_source(yesterday, DEFAULTS)
    result = fetch_source(today, DEFAULTS)

    assert result.content == b"5.6.7.8\n"
    assert result.skipped_by_interval is False
    assert [str(r.url) for r in httpx_mock.get_requests()] == [yesterday.url, today.url]


def test_min_interval_still_protects_the_same_url(httpx_mock: HTTPXMock, cache: Path) -> None:
    source = _source("https://example.com/2026-12-19.txt", min_interval_seconds=3600)
    httpx_mock.add_response(content=b"1.2.3.4\n")
    fetch_source(source, DEFAULTS)
    result = fetch_source(source, DEFAULTS)
    assert result.skipped_by_interval is True and result.content == b"1.2.3.4\n"
    assert len(httpx_mock.get_requests()) == 1


def test_legacy_entry_without_url_keeps_the_interval_but_sends_no_validators(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Entries written before this change carry no url.

    The interval still holds, because it protects an upstream quota (AbuseIPDB
    allows five calls a day). The validators are not sent, because nothing says
    which URL issued them; the cost is one full download.
    """
    source = _source("https://example.com/quota.txt", min_interval_seconds=3600)
    meta_path, body_path = base._cache_paths(source)
    cache.mkdir(parents=True)
    meta_path.write_text(
        json.dumps({"last_fetch_time": time.time(), "etag": '"legacy"'}), encoding="utf-8"
    )
    body_path.write_bytes(b"1.2.3.4\n")

    held = fetch_source(source, DEFAULTS)
    assert held.skipped_by_interval is True and held.content == b"1.2.3.4\n"
    assert httpx_mock.get_requests() == []

    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 7200)
    httpx_mock.add_response(content=b"5.6.7.8\n")
    after = fetch_source(source, DEFAULTS)
    assert after.content == b"5.6.7.8\n"
    assert "if-none-match" not in httpx_mock.get_requests()[0].headers
    assert _meta(cache, source)["url"] == source.url


def test_304_for_a_url_with_no_body_of_its_own_fails_and_clears_validators(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An upstream answering 304 to an unconditional request must not resurrect data.

    The old body is discarded, the fetch time is kept so a quota-limited upstream
    is not hit again inside its interval, and the next permitted fetch is
    unconditional.
    """
    yesterday = _source("https://example.com/2026-12-18.txt", min_interval_seconds=3600)
    today = _source("https://example.com/2026-12-19.txt", min_interval_seconds=3600)
    httpx_mock.add_response(url=yesterday.url, content=b"1.2.3.4\n", headers={"ETag": '"y"'})
    httpx_mock.add_response(url=today.url, status_code=304)

    fetch_source(yesterday, DEFAULTS)
    result = fetch_source(today, DEFAULTS)

    assert result.success is False and result.not_modified is True
    assert result.content == b""
    _, body_path = base._cache_paths(today)
    assert not body_path.exists()
    assert _meta(cache, today) == {
        "last_fetch_time": pytest.approx(time.time(), abs=60),
        "url": today.url,
    }

    # Inside the interval there is no body to serve, so this is reported, not faked.
    held = fetch_source(today, DEFAULTS)
    assert held.success is False and held.skipped_by_interval is True

    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 7200)
    httpx_mock.add_response(url=today.url, content=b"5.6.7.8\n")
    recovered = fetch_source(today, DEFAULTS)
    assert recovered.content == b"5.6.7.8\n"
    assert "if-none-match" not in httpx_mock.get_requests()[-1].headers


def test_stale_fallback_never_serves_another_urls_body(httpx_mock: HTTPXMock, cache: Path) -> None:
    yesterday = _source("https://example.com/2026-12-18.txt", allow_stale_fallback=True)
    today = _source("https://example.com/2026-12-19.txt", allow_stale_fallback=True)
    httpx_mock.add_response(url=yesterday.url, content=b"1.2.3.4\n")
    for _ in range(DEFAULTS.retries):
        httpx_mock.add_response(url=today.url, status_code=503)

    fetch_source(yesterday, DEFAULTS)
    result = fetch_source(today, DEFAULTS)

    assert result.success is False
    assert result.stale_fallback is False
    assert result.content == b""


# --------------------------------------------------------------------------
# End to end through collect_all with the real fetcher.
# --------------------------------------------------------------------------


def _attacks_registry() -> Registry:
    real = load_registry(Path("sources.yaml"))
    attacks = next(s for s in real.sources if s.name == "dshield_attacks")
    return Registry(version=1, defaults=real.defaults, sources=[attacks], allowlist_sources=[])


def test_collect_all_fetches_the_completed_day_and_parses_it(
    httpx_mock: HTTPXMock, cache: Path
) -> None:
    run = datetime(2026, 10, 9, tzinfo=UTC)
    body = (FIXTURES / "dshield_attacks.json").read_bytes()
    httpx_mock.add_response(
        url="https://isc.sans.edu/api/sources/attacks/10000/2026-10-08?json",
        content=body,
        headers={"Content-Type": "text/json;charset=UTF-8"},
    )

    records, status, warnings, _ = collect_all(_attacks_registry(), run, ledger=FreshnessLedger())

    assert status["dshield_attacks"]["status"] == "ok"
    assert status["dshield_attacks"]["records"] == len(records) > 0
    assert not any("dshield_attacks" in w for w in warnings)


def test_an_empty_day_is_still_reported_empty_not_ok(httpx_mock: HTTPXMock, cache: Path) -> None:
    """If ISC ever returns an empty completed day, the warning must still fire."""
    run = datetime(2026, 12, 20, tzinfo=UTC)
    httpx_mock.add_response(
        url="https://isc.sans.edu/api/sources/attacks/10000/2026-12-19?json",
        content=b"[]",
        headers={"Content-Type": "text/json;charset=UTF-8"},
    )

    records, status, warnings, _ = collect_all(_attacks_registry(), run, ledger=FreshnessLedger())

    assert records == []
    assert status["dshield_attacks"]["status"] == "empty"
    assert "dshield_attacks: returned zero usable records" in warnings
