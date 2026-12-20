"""Backfill per-source outcomes into feeds/history.json from committed run reports.

ADR-076 adds ``source_status`` to each history entry going forward. Without a
backfill, every existing outage would start counting on the day the change
deployed, and a provider already dead for a month would wait another month
before anyone was asked to decide on it. Every completed refresh committed
``feeds/run-report.txt`` with the same timestamp as its history entry, so the
outcomes can be read back exactly from git history.

One limitation, stated rather than hidden: run reports do not record whether
the min-interval cache answered, so a backfilled entry reports such a run as
its status (normally ``ok``) instead of ``held``. That can only overstate a
source's availability, never understate it, so it cannot make a source look
eligible for retirement.

Idempotent: entries that already carry ``source_status`` are left alone, and
the file is rewritten in the format ``append_history`` uses. Needs a full clone
(``git fetch --unshallow`` on a shallow one).

Usage: ``uv run python scripts/backfill_source_status.py [--history feeds/history.json]``
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

REPORT = "feeds/run-report.txt"
HEADER = re.compile(r"^xfeeds run (\S+)\s*$")
SOURCE_LINE = re.compile(r"^    (\S+)\s+(\S.*)$")
STATUSES = ("stale", "empty", "expired", "skipped", "failed")


def parse_run_report(text: str) -> tuple[str, dict[str, str]] | None:
    """Return ``(generated_at, {source: status})`` from one run report.

    The report prints ``N records`` for ``ok`` and the status word otherwise,
    optionally followed by ``(error)``. Anything unrecognised is a parse
    failure for the whole report, because a guessed status is worse than none.
    """
    lines = text.splitlines()
    if not lines:
        return None
    header = HEADER.match(lines[0])
    if not header:
        return None
    statuses: dict[str, str] = {}
    for line in lines[1:]:
        match = SOURCE_LINE.match(line)
        if not match:
            continue
        name, detail = match.groups()
        if re.fullmatch(r"\d+ records", detail):
            statuses[name] = "ok"
            continue
        word = detail.split(" ", 1)[0]
        if word not in STATUSES:
            return None
        statuses[name] = word
    if not statuses:
        return None
    return header.group(1), dict(sorted(statuses.items()))


def reports_from_git() -> dict[str, dict[str, str]]:
    """Every committed run report, keyed by its ``generated_at``."""
    shas = subprocess.run(
        ["git", "log", "--format=%H", "--", REPORT], check=True, capture_output=True, text=True
    ).stdout.split()
    reports: dict[str, dict[str, str]] = {}
    for sha in shas:
        shown = subprocess.run(
            ["git", "show", f"{sha}:{REPORT}"], capture_output=True, text=True, check=False
        )
        if shown.returncode != 0:
            continue
        parsed = parse_run_report(shown.stdout)
        if parsed is not None:
            reports.setdefault(parsed[0], parsed[1])
    return reports


def backfill(history: list[dict[str, object]], reports: dict[str, dict[str, str]]) -> int:
    """Fill ``source_status`` in place where a matching report exists. Returns the count."""
    filled = 0
    for entry in history:
        if "source_status" in entry:
            continue
        statuses = reports.get(str(entry.get("generated_at")))
        if statuses is not None:
            entry["source_status"] = statuses
            filled += 1
    return filled


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--history", type=Path, default=Path("feeds/history.json"))
    args = parser.parse_args()
    if (
        subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        == "true"
    ):
        print("shallow clone: run `git fetch --unshallow` first", file=sys.stderr)
        return 2
    history = json.loads(args.history.read_text(encoding="utf-8"))
    filled = backfill(history, reports_from_git())
    missing = sum(1 for entry in history if "source_status" not in entry)
    args.history.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")
    print(f"backfilled {filled} entries; {missing} without a matching run report")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
