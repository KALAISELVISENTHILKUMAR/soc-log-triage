# SOC Log Triage

[Open the live browser tool](https://kalaiselvisenthilkumar.github.io/soc-log-triage/browser/). Reviews pasted or selected authorized log data without transmitting it. It operates while open and is not an always-on service.

An offline SOC practice project for examining **synthetic authentication records**.
It creates a JSON incident worksheet when the same account and source IP have
three or more failures in ten minutes followed by a successful sign-in. The
worksheet is a prompt for analyst review, not proof of compromise.

## Run

Requires Python 3.11+ and no dependencies, network connection, or credentials.

```sh
python triage.py auth.jsonl > worksheet.json
python -m unittest -v
```

The synthetic fixture produces one finding. Exit status is **0** for no findings,
**1** for a generated finding, and **2** for invalid input or usage.

## Inputs and evidence

Each JSONL line must contain a timezone-aware ISO timestamp, account string,
IPv4/IPv6 source address, and an outcome of `success` or `failure`. Events are
sorted by UTC timestamp, then by original file line for equal timestamps.
Failure counts reset after each success. `--threshold` and `--window-minutes`
configure the rule. Evidence references are original, one-based input lines.

## Limitations

This prototype does not ingest live logs, perform network actions, or correlate
accounts across different IPs. Normal password mistakes can trigger review, and
account changes and shared addresses can complicate interpretation. It loads
the file into memory; use small synthetic fixtures only.

## Project status

AI-assisted portfolio starter, verified locally using the included synthetic
fixture and tests. It is a practice project, not a production or deployed SOC
system.

## Read-only follow mode

Open a dedicated local JSONL file (not a system log). From the repo directory:

```sh
touch demo-live.jsonl
python follow.py demo-live.jsonl
```

In another terminal, append the included chronological synthetic fixture:

```sh
cat auth-live.jsonl >> demo-live.jsonl
```

The follower is foreground-only; Ctrl+C stops it. It starts at EOF unless
`--from-start` is given. Every LF-complete record is considered once per read
position; partial lines are retained until their LF arrives, and any partial
record present *before* startup is skipped. In-place truncation or a changed
already-read suffix emits a reset and discards buffered records and correlation
state. File-identity replacement stops rather than crossing into another file.
This is best-effort detection of a rewriting producer, not a log-rotation
collector; some rewrites can preserve the tracked suffix and remain undetected.

The live path accepts only four structured auth metadata fields, requires
nondecreasing event time, buffers bounded failure history, and reports evidence
byte offsets plus a stable pseudonymous key (not an anonymization guarantee).
It emits no raw record values, executes no responses, and never connects to a
host. Local OS, trusted regular-file source, POSIX no-follow support required.
