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
from typing import Any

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


# --------------------------------------------------------------------------
# Review hardening: the body/metadata claim, and configurations the cache
# cannot honour.
# --------------------------------------------------------------------------


def test_aware_non_utc_run_time_is_converted_to_utc_first() -> None:
    """01:00 at UTC+5 is 20:00 UTC the previous day, so the completed day is two back."""
    from datetime import timedelta, timezone

    observed = datetime(2026, 12, 20, 1, 0, tzinfo=timezone(timedelta(hours=5)))
    assert _source().resolve_url(None, observed).endswith("/2026-12-18?json")


def test_registry_rejects_levels_combined_with_min_interval() -> None:
    with pytest.raises(ValidationError, match="cannot combine levels"):
        _registry(
            _source("https://example.com/{level}.txt", levels=[3, 4], min_interval_seconds=3600)
        )


def test_registry_rejects_literal_braces() -> None:
    with pytest.raises(ValidationError, match="literal brace"):
        _registry(_source("https://example.com/{{x}}.txt"))


def test_registry_rejects_placeholders_in_allowlist_urls() -> None:
    """Allowlist URLs are fetched as written, so a placeholder would be sent literally."""
    from xfeeds.models import AllowlistSourceConfig

    with pytest.raises(ValidationError, match="may not use placeholders"):
        Registry(
            version=1,
            defaults=DEFAULTS,
            sources=[],
            allowlist_sources=[
                AllowlistSourceConfig(
                    name="allow", parser="plain_text", url="https://example.com/{previous_utc_day}"
                )
            ],
        )


def test_failed_body_write_cannot_leave_metadata_pointing_at_an_old_body(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disk full while caching today's body must not let yesterday's be served as today's."""
    yesterday = _source("https://example.com/2026-12-18.txt", min_interval_seconds=3600)
    today = _source("https://example.com/2026-12-19.txt", min_interval_seconds=3600)
    httpx_mock.add_response(url=yesterday.url, content=b"1.2.3.4\n")
    httpx_mock.add_response(url=today.url, content=b"5.6.7.8\n")
    fetch_source(yesterday, DEFAULTS)

    import os as _os

    original_replace = _os.replace

    def no_space(src: Any, dst: Any) -> None:
        if str(dst).endswith(".body"):
            raise OSError(28, "No space left on device")
        original_replace(src, dst)

    monkeypatch.setattr("xfeeds.collectors.base.os.replace", no_space)
    fresh = fetch_source(today, DEFAULTS)
    assert fresh.content == b"5.6.7.8\n"  # this run still uses what it downloaded

    # The tombstone disowns the stuck body, so the next run fetches instead.
    httpx_mock.add_response(url=today.url, content=b"5.6.7.8\n")
    again = fetch_source(today, DEFAULTS)
    assert again.content == b"5.6.7.8\n"
    assert again.skipped_by_interval is False


def test_when_the_new_body_cannot_be_written_a_tombstone_disowns_the_old_one(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither the new body nor the removal of the old one can be written.

    The metadata must then stop vouching for the body file, so the next run
    inside the interval fetches instead of serving yesterday's list as today's.
    """
    yesterday = _source("https://example.com/2026-12-18.txt", min_interval_seconds=3600)
    today = _source("https://example.com/2026-12-19.txt", min_interval_seconds=3600)
    httpx_mock.add_response(url=yesterday.url, content=b"1.2.3.4\n")
    fetch_source(yesterday, DEFAULTS)

    real_unlink = Path.unlink

    def unlink_except_bodies(self: Path, missing_ok: bool = False) -> None:
        if self.suffix == ".body":
            raise OSError(13, "Permission denied")
        real_unlink(self, missing_ok=missing_ok)

    import os as _os

    original_replace = _os.replace

    def no_replace(src: Any, dst: Any) -> None:
        if str(dst).endswith(".body"):
            raise OSError(13, "Permission denied")
        original_replace(src, dst)

    monkeypatch.setattr("xfeeds.collectors.base.os.replace", no_replace)
    monkeypatch.setattr(Path, "unlink", unlink_except_bodies)
    httpx_mock.add_response(url=today.url, content=b"5.6.7.8\n")
    assert fetch_source(today, DEFAULTS).content == b"5.6.7.8\n"

    meta_path, body_path = base._cache_paths(today)
    assert body_path.read_bytes() == b"1.2.3.4\n"  # the stale body really is stuck
    assert json.loads(meta_path.read_text()) == base.TOMBSTONE
    assert not body_path.with_name(body_path.name + ".tmp").exists()

    httpx_mock.add_response(url=today.url, content=b"5.6.7.8\n")
    again = fetch_source(today, DEFAULTS)
    assert again.content == b"5.6.7.8\n"
    assert again.skipped_by_interval is False


def test_legacy_entry_receiving_an_unrequested_304_fails_instead_of_serving_its_body(
    httpx_mock: HTTPXMock, cache: Path
) -> None:
    source = _source("https://example.com/legacy.txt")
    meta_path, body_path = base._cache_paths(source)
    cache.mkdir(parents=True)
    meta_path.write_text(json.dumps({"last_fetch_time": 0, "etag": '"old"'}), encoding="utf-8")
    body_path.write_bytes(b"1.2.3.4\n")
    httpx_mock.add_response(status_code=304)

    result = fetch_source(source, DEFAULTS)

    assert "if-none-match" not in httpx_mock.get_requests()[0].headers
    assert result.success is False and result.content == b""
    assert not body_path.exists()


def test_failed_meta_write_after_a_body_write_cannot_pair_one_url_with_anothers_body(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ipsum-style alternation: L8 cached with an ETag, then L3's meta write fails.

    Without the tombstone, the next L8 request sent L8's ETag, got a 304, and was
    handed L3's body as L8's.
    """
    level8 = _source("https://example.com/levels/8.txt")
    level3 = _source("https://example.com/levels/3.txt")
    httpx_mock.add_response(url=level8.url, content=b"8.8.8.8\n", headers={"ETag": '"e8"'})
    fetch_source(level8, DEFAULTS)

    real_write_text = Path.write_text

    def fail_second_meta_write(self: Path, data: str, *args: Any, **kwargs: Any) -> int:
        # Every metadata write fails except a tombstone, so L3's real claim is lost.
        if ".meta.json" in self.name and json.loads(data) != base.TOMBSTONE:
            raise OSError(28, "No space left on device")
        return real_write_text(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", fail_second_meta_write)
    httpx_mock.add_response(url=level3.url, content=b"3.3.3.3\n")
    fetch_source(level3, DEFAULTS)
    monkeypatch.setattr(Path, "write_text", real_write_text)

    httpx_mock.add_response(url=level8.url, content=b"8.8.8.8\n")
    served = fetch_source(level8, DEFAULTS)
    assert "if-none-match" not in httpx_mock.get_requests()[-1].headers
    assert served.content == b"8.8.8.8\n"


def test_unremovable_body_on_an_unrequested_304_is_disowned(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = _source("https://example.com/legacy.txt", allow_stale_fallback=True)
    meta_path, body_path = base._cache_paths(source)
    cache.mkdir(parents=True)
    meta_path.write_text(json.dumps({"last_fetch_time": 0}), encoding="utf-8")
    body_path.write_bytes(b"1.2.3.4\n")
    real_unlink = Path.unlink

    def unlink_except_bodies(self: Path, missing_ok: bool = False) -> None:
        if self.suffix == ".body":
            raise OSError(13, "Permission denied")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink_except_bodies)
    httpx_mock.add_response(status_code=304)
    assert fetch_source(source, DEFAULTS).success is False
    assert json.loads(meta_path.read_text()) == base.TOMBSTONE

    # Even stale fallback, the last consumer of a legacy body, must now ignore it.
    for _ in range(DEFAULTS.retries):
        httpx_mock.add_response(status_code=503)
    failed = fetch_source(source, DEFAULTS)
    assert failed.stale_fallback is False and failed.content == b""


def test_registry_rejects_literal_braces_in_allowlist_urls() -> None:
    from xfeeds.models import AllowlistSourceConfig

    with pytest.raises(ValidationError, match="may not use placeholders"):
        Registry(
            version=1,
            defaults=DEFAULTS,
            sources=[],
            allowlist_sources=[
                AllowlistSourceConfig(name="a", parser="plain_text", url="https://e.com/{{x}}")
            ],
        )


def test_body_is_not_replaced_when_the_old_claim_cannot_be_withdrawn(
    httpx_mock: HTTPXMock, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No metadata write works at all: the old body must stay with its own claim."""
    level8 = _source("https://example.com/levels/8.txt")
    level3 = _source("https://example.com/levels/3.txt")
    httpx_mock.add_response(url=level8.url, content=b"8.8.8.8\n", headers={"ETag": '"e8"'})
    fetch_source(level8, DEFAULTS)

    real_write_text = Path.write_text

    def no_meta(self: Path, data: str, *args: Any, **kwargs: Any) -> int:
        if ".meta.json" in self.name:
            raise OSError(28, "No space left on device")
        return real_write_text(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", no_meta)
    httpx_mock.add_response(url=level3.url, content=b"3.3.3.3\n")
    assert fetch_source(level3, DEFAULTS).content == b"3.3.3.3\n"
    monkeypatch.setattr(Path, "write_text", real_write_text)

    _, body_path = base._cache_paths(level8)
    assert body_path.read_bytes() == b"8.8.8.8\n"
    httpx_mock.add_response(url=level8.url, status_code=304)
    served = fetch_source(level8, DEFAULTS)
    assert served.content == b"8.8.8.8\n"


def test_unreadable_metadata_vouches_for_nothing(httpx_mock: HTTPXMock, cache: Path) -> None:
    """A truncated meta file is not a legacy entry: its body is unusable even as fallback."""
    source = _source("https://example.com/allow.txt", allow_stale_fallback=True)
    meta_path, body_path = base._cache_paths(source)
    cache.mkdir(parents=True)
    meta_path.write_text("", encoding="utf-8")
    body_path.write_bytes(b"1.2.3.4\n")
    for _ in range(DEFAULTS.retries):
        httpx_mock.add_response(status_code=503)
    result = fetch_source(source, DEFAULTS)
    assert result.success is False and result.stale_fallback is False
