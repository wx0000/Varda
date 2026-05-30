# Varda

**A configurable, correlation-first security log analyzer.**

Varda ingests heterogeneous log files — Apache access logs and Linux `auth.log` —
detects security incidents using rules defined in a YAML config, and **correlates
findings across files by source IP** to reconstruct multi-stage attacks. The output
is a grouped, severity-sorted, human-readable report that tells you *what* happened,
*where*, *when*, *why* it was flagged, and *how serious* it is — without sending you
back to the raw logs.

It is built around one principle borrowed from the domain it serves: **don't trust a
single signal.** Four failed web logins mean little alone. Four failed SSH logins mean
little alone. The *same IP* doing both and then succeeding is a breach. Correlation is
the point of this tool, not a feature bolted onto it.

---

## What it detects

All detections are grounded in concrete log lines — no speculative threats. Against the
bundled `sample-logs/`, Varda surfaces:

| Source | Incident | Severity | Why |
|---|---|---|---|
| `10.0.0.50` | Brute force on `/login` (repeated `401` → `200`) **correlated** with SSH `Failed password` → `Accepted` for `admin` | **High** | Successful breach confirmed by two independent sources |
| `203.0.113.5` | Path traversal `GET /admin/../../../etc/passwd`, preceded by `/admin` probing, **correlated** with SSH user enumeration | **High** | Web-side intrusion attempt plus credential discovery |
| `10.0.0.88` | SQL injection — `UNION SELECT` and `DROP TABLE` payloads in `/search?q=` | **High** | Two distinct injection attempts |
| `172.16.0.20` | Recon scan — burst of `/admin`, `/phpmyadmin`, `/wp-admin`, `/.env`, `/config.php` within ~1s | **Medium** | Automated path enumeration |
| `johndoe` | Sensitive-file access — `sudo cat /etc/shadow` | **Medium/High** | Password-hash file read by a named user; flagged for review |

## What it deliberately does *not* flag

A detector that never lies is a detector nobody trusts. Varda treats benign-but-suspicious
cases as **first-class output**: it states *why* it did not raise an alarm, so a dismissed
case looks like judgment instead of a miss.

- **`/search?q=O'Brien`** — an apostrophe in a surname, not SQL injection. The SQLi rule
  matches injection *structure* (`UNION SELECT`, statement terminators), not a stray quote.
- **`deploy` user** — `Accepted publickey` followed by `sudo systemctl restart nginx` is a
  legitimate key-authenticated admin operation, not an intrusion.
- **`10.0.0.99`** — repeated `POST`s that end in `429`, not `401`. This is rate limiting
  (throttling), not failed authentication. Status code disambiguates the two.
- **Malformed lines** — corrupt entries are skipped and counted, never fatal. The run
  reports how many lines it could not parse.

---

## How to run

> Requires **Python 3.10+** (uses modern type-hint syntax).

```bash
git clone <repo-url>
cd varda
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Analyze the bundled sample logs:

```bash
python analyze.py sample-logs/webserver.log sample-logs/auth.log
```

Use a custom rule set:

```bash
python analyze.py sample-logs/webserver.log sample-logs/auth.log --config rules.yaml
```

The tool is **non-interactive and argument-driven** by design — it composes cleanly into
a pipeline or a scheduled job, and produces deterministic output for the same input.

---

## Architecture

A linear pipeline with one clear responsibility per stage. Each stage is independently
testable and can be changed without touching the others.

```mermaid
flowchart LR
    A[Log files] --> B[Parsers<br/>Apache + syslog]
    B --> C[Normalized events]
    C --> D[Detection engine<br/>rules from YAML]
    D --> E[Findings]
    E --> F[Correlation<br/>join by source IP]
    F --> G[Reporter<br/>grouped · severity-sorted]
    G --> H[Actionable report]
```

- **Parsers** turn each log format into a common, normalized event shape. Unparseable
  lines are skipped and counted, never fatal.
- **Detection engine** applies rules loaded from `rules.yaml`. Thresholds, patterns, and
  severities are configuration — not code.
- **Correlation** joins findings across files by source IP and orders them chronologically
  into a per-IP **attack story** (recon → attempt → success → lateral movement).
- **Reporter** groups by IP/incident, sorts by severity, and emits the final report.

### Configuring rules — `rules.yaml`

Rules are data. Adding a detection or changing a threshold never requires editing the
engine.

```yaml
- name: brute_force_login        # unique identifier
  type: threshold                # regex | threshold | sequence
  threshold: { count: 4, window_seconds: 10 }
  severity: high                 # low | medium | high
  description: "N failed logins within a window followed by a success"

- name: sql_injection
  type: regex
  pattern: "(?i)(union\\s+select|drop\\s+table|;\\s*--)"
  severity: high
  description: "SQL injection payload structure in a query string"
```

| Field | Applies to | Meaning |
|---|---|---|
| `name` | all | Unique rule identifier |
| `type` | all | Which engine handles it: `regex`, `threshold`, or `sequence` |
| `pattern` | `regex` | Regular expression to match against the event |
| `threshold` | `threshold` | `{ count, window_seconds }` — N events within T seconds |
| `severity` | all | `low` / `medium` / `high` |
| `description` | all | One line: what it catches and why |

---

## Design decisions & trade-offs

The thinking, not just the usage.

- **Single responsibility per stage.** Parsing, detection, correlation, and reporting are
  separate concerns with clean boundaries. This is the one structural decision that pays
  off on a tool this size: each stage is unit-testable in isolation and replaceable
  without ripple.
- **Rules are configuration, not code (open/closed).** Patterns, thresholds, and
  severities live in `rules.yaml`. A new rule is a new YAML entry — the engine is closed
  for modification, open for extension. A reviewer changing a threshold should never have
  to read Python.
- **A minimal rule vocabulary.** Three rule types — `regex`, `threshold`, `sequence` —
  cover every incident in the dataset. The engine dispatches on `type`. More rule types
  would be speculative complexity.
- **Correlation is the centerpiece.** The high-severity incidents (`10.0.0.50`,
  `203.0.113.5`) only become *confirmed* when web-side and auth-side evidence line up by
  IP. Single-source findings are reported with lower confidence than corroborated ones.
- **False positives are a feature, not a silence.** The report documents *why* borderline
  cases (`O'Brien`, `deploy`, the `429` throttle) were dismissed. Silent omission reads as
  a miss; explained dismissal reads as judgment.
- **Argument-driven, not interactive.** A security tool that asks questions can't run
  unattended in a pipeline and isn't deterministic. Flags and positional arguments win.
- **Deliberately *not* built: streaming, worker threads, load balancing.** The current
  dataset is bounded and small. Asynchronous threading or a load balancer here would be
  solving a problem that does not exist — and sizing a solution to its problem is itself a
  design decision. The scaling path is documented below as the honest next phase, not
  prematurely engineered into a recruitment-scope tool.

---

## Example output

> Representative of the report format. Finalize the exact rendering against a real run.

```
=== SECURITY ANALYSIS REPORT ===
Sources: webserver.log, auth.log   |   Parsed: 31 lines   |   Skipped (malformed): 1

[HIGH] 10.0.0.50 — Credential brute force → successful breach
  Attack story (chronological):
    10:00:03–06  webserver  4× POST /login → 401          (rule: brute_force_login)
    10:00:03–06  auth        4× Failed password for admin  (rule: ssh_failed_burst)
    10:00:07     webserver  POST /login → 200              (success after failures)
    10:00:07     auth        Accepted password for admin   (CORRELATED → breach)
  Why: failure burst on two independent sources resolving to the same IP, then success.

[HIGH] 203.0.113.5 — Path traversal + SSH user enumeration
  ...

[MEDIUM] 172.16.0.20 — Automated recon scan
  ...

--- Not flagged (reviewed, benign) ---
  192.168.1.14  /search?q=O'Brien   apostrophe in a surname, not SQLi
  deploy        publickey + sudo    legitimate key-auth admin operation
  10.0.0.99     429 after POSTs     rate limiting, not failed authentication
```

---

## Testing

```bash
pytest -q
```

- **Framework:** pytest, table-driven for both parsers and detectors.
- **Fixtures from the real logs.** Tests assert against the bundled sample logs (or trimmed
  slices), not invented data.
- **Positive and negative coverage.** Every detected incident has a passing test; every
  benign case has an explicit assertion that it is *not* alarmed; malformed input has a
  "does not crash" test.
- **Deterministic.** No network, no randomness, no wall-clock dependence.

See [`docs/TESTING.md`](docs/TESTING.md) for the full test matrix and a manual
verification procedure. Coverage is anchored to the golden dataset (a positive test
per detection, a negative test per benign case, malformed handling, plus an
end-to-end gate); exhaustive unit and regression coverage is deliberately deferred to
a following phase.

---

## Future work & scaling

The tool is deliberately scoped to a single-pass, argument-driven CLI over bounded log
files — the right size for the current dataset. The following are intentionally **not**
built; they are the path to a high-volume, continuous deployment, described here to show
the scaling model rather than to inflate the scope.

- **Streaming ingestion.** Replace full-file reads with generator-based, line-at-a-time
  iteration so memory stays flat regardless of file size, with time-windowed buffers for
  the time-based rules (N events in T seconds) and deduplication of repeated findings.
- **CI integration.** The CLI is non-interactive and returns a meaningful exit code, so it
  drops into a pipeline unchanged. A minimal illustrative `Jenkinsfile` (build → run the
  analyzer on a log artifact → publish the report, fail the stage on high-severity
  findings) demonstrates the shape; production wiring is out of scope here.
- **Notification hooks.** A thin notifier interface (`notify(event, report)` with pluggable
  backends) would let a run emit start/finish events without coupling the detection core to
  any transport. Left as an interface boundary, not implemented.
- **Credential handling.** Any future backend needing secrets reads them from a gitignored
  `.env` as environment variables — never hardcoded, never committed.

---

## Project layout

```
.
├── analyze.py            # CLI entrypoint (argument parsing → pipeline)
├── rules.yaml            # detection rules (configuration, not code)
├── requirements.txt
├── sample-logs/          # webserver.log (Apache) + auth.log (syslog)
├── tests/                # table-driven pytest: positive, negative, malformed
└── docs/ai-history/      # development transcripts (how the work was done)
```