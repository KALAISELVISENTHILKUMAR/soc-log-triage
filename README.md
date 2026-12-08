# SOC Log Triage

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
