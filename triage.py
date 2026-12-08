"""Offline triage for synthetic JSONL authentication records."""
import argparse
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import sys


def read_events(source):
    events = []
    for i, raw in enumerate(source, 1):
        if not raw.strip():
            continue
        try:
            row = json.loads(raw)
            if not isinstance(row, dict):
                raise ValueError("event must be an object")
            ts, account, ip, outcome = (row[k] for k in ("timestamp", "account", "source_ip", "outcome"))
            if not all(isinstance(x, str) and x.strip() for x in (ts, account, ip, outcome)):
                raise ValueError("event fields must be nonempty strings")
            if outcome not in {"success", "failure"}:
                raise ValueError("outcome must be success or failure")
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                raise ValueError("timestamp must include a UTC offset")
            events.append((ts.astimezone(timezone.utc), i, account, str(ipaddress.ip_address(ip)), outcome))
        except (KeyError, ValueError) as exc:
            raise ValueError(f"line {i}: {exc}") from exc
    return sorted(events)


def correlate(events, threshold, window):
    recent = defaultdict(deque)
    findings = []
    for stamp, line, account, ip, outcome in events:
        bucket = recent[(account, ip)]
        while bucket and stamp - bucket[0][0] > window:
            bucket.popleft()
        if outcome == "failure":
            bucket.append((stamp, line))
        else:
            if len(bucket) >= threshold:
                findings.append({
                    "rule": "auth_failures_then_success",
                    "disposition": "needs_review",
                    "account": account,
                    "source_ip": ip,
                    "success_at_utc": stamp.isoformat(),
                    "failure_count": len(bucket),
                    "evidence_lines": [entry[1] for entry in bucket] + [line],
                    "analyst_next_steps": [
                        "Check whether the sign-in was expected.",
                        "Review related identity alerts under your team's procedures.",
                    ],
                    "analyst_notes": "",
                })
            bucket.clear()
    return findings


def positive(value):
    result = int(value)
    if result < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="synthetic JSONL input")
    parser.add_argument("--threshold", type=positive, default=3)
    parser.add_argument("--window-minutes", type=positive, default=10)
    options = parser.parse_args(argv)
    try:
        with options.source.open(encoding="utf-8") as handle:
            events = read_events(handle)
        findings = correlate(events, options.threshold, timedelta(minutes=options.window_minutes))
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"events_reviewed": len(events), "findings": findings}, indent=2))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
