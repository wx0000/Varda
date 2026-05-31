# Varda

**A configurable, correlation-first security log analyzer.**

Varda ingests heterogeneous log files — Apache access logs and Linux `auth.log` —
detects security incidents using rules defined in a YAML config, and **correlates
findings across files by actor** (source IP, or username for `sudo`) to reconstruct
multi-stage attacks. The output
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
| `johndoe` | Sensitive-file access — `sudo` read of `/etc/shadow` | **High** | Password-hash file read by a named user — legitimate admin or insider; flagged for review |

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
python3 -m venv .venv && source .venv/bin/activate
# Windows (PowerShell/cmd): python -m venv .venv && .venv\Scripts\activate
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

Emit machine-readable JSON instead of the text report — the same findings, correlations,
and dismissals as structured records, for CI/SIEM consumers:

```bash
python analyze.py sample-logs/webserver.log sample-logs/auth.log --format json
```

The tool is **non-interactive and argument-driven** by design — it composes cleanly into
a pipeline or a scheduled job, and produces deterministic output for the same input.

### Exit codes

The run returns a meaningful exit code, so a pipeline can gate on the result:

| Code | Meaning |
|---|---|
| `0` | clean — no incidents |
| `1` | incidents found |
| `2` | input / config error (e.g. missing file, unreadable YAML) — printed as `error: …` on stderr, never a traceback |

Gate on any finding via the exit code, or read `summary.max_severity` from the JSON to
gate on high-severity specifically:

```bash
python analyze.py web.log auth.log --format json | jq -e '.summary.max_severity != "high"'
```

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
    E --> F[Correlation<br/>join by actor]
    F --> G[Reporter<br/>grouped · severity-sorted]
    G --> H[Actionable report]
```

- **Parsers** turn each log format into a common, normalized event shape. Unparseable
  lines are skipped and counted, never fatal.
- **Detection engine** applies rules loaded from `rules.yaml`. Thresholds, patterns, and
  severities are configuration — not code.
- **Correlation** joins findings across files **by actor** — source IP for web/SSH events,
  username for `sudo` — and orders them chronologically into a per-actor **attack story**
  (recon → attempt → success → lateral movement). The cross-source breach cases
  (`10.0.0.50`, `203.0.113.5`) join by IP; `sudo` actors (`johndoe`, `deploy`) join by
  username.
- **Reporter** groups by IP/incident, sorts by severity, and emits the final report.

### Configuring rules — `rules.yaml`

Rules are data. Adding a detection or changing a threshold never requires editing the
engine.

Each rule names an evaluator (`type`), a `selector` that picks the events it looks at,
and the parameters for that evaluator. Three evaluators cover the whole dataset:
`regex` (one line is dispositive), `threshold` (volume in a time window), and `sequence`
(ordered state — N failures *then* a success). The following are the real rules, verbatim
from `rules.yaml`:

```yaml
# sequence — N failed logins (401) then a success (200) on /login from one IP.
- name: brute_force_login
  type: sequence                   # regex | threshold | sequence
  severity: high                   # low | medium | high
  description: "Repeated failed logins (401) then a success (200) on /login from one IP — credentials guessed."
  selector:
    kind: http_request             # which event kind to consider
    where:
      uri: /login                  # field equality predicate
  sequence:
    failure_status: 401
    success_status: 200
    min_failures: 3
    window_seconds: 60

# regex — SQL-injection keyword structure in the URI (the rule is `sqli_in_uri`).
- name: sqli_in_uri
  type: regex
  severity: high
  description: "SQL-injection keyword sequence in the request URI (UNION SELECT / DROP TABLE)."
  selector:
    kind: http_request
  field: uri                       # which event field the pattern matches against
  pattern: "(?i)(union\\s+select|drop\\s+table)"

# threshold — a burst of DISTINCT error-returning paths from one IP (recon scan).
- name: recon_path_scan
  type: threshold
  severity: medium
  description: "Burst of distinct paths returning 403/404 from one IP — automated path/recon scanning."
  selector:
    kind: http_request
    where:
      status_in: [403, 404]        # membership predicate
  distinct: uri                    # count DISTINCT uris, not raw hits
  threshold:
    count: 5
    window_seconds: 5
```

| Field | Applies to | Meaning |
|---|---|---|
| `name` | all | Unique rule identifier (shown in the report) |
| `type` | all | Which evaluator runs it: `regex`, `threshold`, or `sequence` |
| `severity` | all | `low` / `medium` / `high` — traced to the rule, not guessed |
| `description` | all | One line: what it catches and why (surfaced verbatim in the report) |
| `selector.kind` | all | Event kind to consider (`http_request`, `sudo_command`, …); omit to match across kinds |
| `selector.where` | all (optional) | Field predicates: equality (`status: 403`, `uri: /login`) or `status_in: [403, 404]` membership |
| `field` | `regex` | Which event field the `pattern` is matched against (e.g. `uri`, `command`) |
| `pattern` | `regex` | Regular expression (compiled once at load time) |
| `threshold` | `threshold` | `{ count, window_seconds }` — N events within T seconds (sliding window) |
| `distinct` | `threshold` (optional) | Count *distinct* values of this field instead of raw events |
| `sequence` | `sequence` | `{ failure_status, success_status, min_failures, window_seconds }` — ≥N failures then a success within the window |

### Documenting dismissals — `dismissals:`

The "why NOT flagged" section is configuration too. A dismissal is **not** a detection: it
raises no alarm and produces no `Finding`. It reuses the same `selector` primitive the
rules use to pick the evidence line(s), then renders the human `reason`.

```yaml
dismissals:
  - label: 192.168.1.14                          # actor/handle shown in the report
    looks_like: SQL injection (apostrophe in query)
    selector:
      kind: http_request
      where:
        ip: 192.168.1.14
    reason: "Apostrophe in the surname O'Brien, not injection. The SQLi rule matches injection structure (UNION SELECT / DROP TABLE), not a stray quote."

  - label: deploy                                # kind-less selector spans BOTH the
    looks_like: privileged ssh + sudo            # publickey login and the sudo command,
    selector:                                    # because both carry user == "deploy"
      where:
        user: deploy
    reason: "Key-authenticated (publickey, not password) admin session running a known ops command (systemctl restart nginx) — legitimate, not an intrusion."
```

| Field | Meaning |
|---|---|
| `label` | The actor/handle shown in the `NOT FLAGGED (reviewed)` section |
| `looks_like` | The surface pattern it superficially resembles |
| `selector` | Same `select` primitive as rules — picks the real evidence line(s) to show |
| `reason` | The human judgment: why this is benign |

Two behaviors make this judgment rather than a hardcoded allow-list:

- **Grounded, or silent.** A dismissal renders **only if its `selector` matches a real log
  line**; if nothing matches it is skipped silently — the report never claims a dismissal
  for an actor absent from the logs.
- **Consistency guard.** If any matched event's actor *also* produced a finding, the
  dismissal is dropped. An actor can never be both flagged and dismissed.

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

## Known limitations

Stating these is a maturity signal, not an admission of failure — it embodies the
"don't trust a single signal / know your blind spots" posture the tool is built on.

- **No standalone SSH detection.** SSH brute force and user-enumeration surface only
  when the *same actor* also trips a web-side rule (correlation enrichment). An
  SSH-only attack with no web footprint is not flagged today. This is a deliberate
  scoping choice — single failed logins are noise; correlation is the signal — but a
  pure-SSH actor is a real blind spot. (Closing it is two threshold rules in
  `rules.yaml`, expressible without engine changes.)
- **Timestamp assumptions.** `auth.log` (syslog) carries no year or timezone; the
  parser assumes **2025 + UTC** so both formats compare directly. Multi-year logs or
  non-UTC offsets need explicit handling.
- **"Skipped" conflates malformed and unmodeled.** A well-formed but unrecognised
  syslog message is counted as skipped, the same as corrupt input.
- **Dismissal grounding is shallow.** A dismissal proves the benign line *exists for
  that actor*, not that it is benign *for the stated reason*. The consistency guard
  catches actor-level collisions (flagged ⇒ never dismissed), not rule-level
  contradictions.
- **Streaming is not end-to-end.** Reading is lazy (line-at-a-time), but the pipeline
  then materialises all events in memory before detection; the time-based rules group
  per actor in memory. True streaming with time-windowed buffers is the documented
  next step.

---

## Example output

> Verbatim output of `python analyze.py sample-logs/webserver.log sample-logs/auth.log`.

```
=== VARDA SECURITY ANALYSIS ===
Sources: webserver.log, auth.log
Parsed: 44 events  |  Skipped (malformed): 1

Incidents: 5 (severity-sorted)

[HIGH] 10.0.0.50 — CONFIRMED BREACH (cross-source: auth.log + webserver.log)
  What:  brute_force_login — Repeated failed logins (401) then a success (200) on /login from one IP — credentials guessed.
  When:  10:00:03 – 10:00:25
  Story: attempt×8 → success×2
    10:00:03  auth.log:1        attempt   Failed password for admin
    10:00:03  webserver.log:3   attempt   POST /login → 401  [brute_force_login]
    10:00:04  auth.log:2        attempt   Failed password for admin
    10:00:04  webserver.log:4   attempt   POST /login → 401  [brute_force_login]
    10:00:05  auth.log:3        attempt   Failed password for admin
    10:00:05  webserver.log:5   attempt   POST /login → 401  [brute_force_login]
    10:00:06  auth.log:4        attempt   Failed password for admin
    10:00:06  webserver.log:6   attempt   POST /login → 401  [brute_force_login]
    10:00:07  auth.log:5        success   Accepted password for admin
    10:00:07  webserver.log:7   success   POST /login → 200  [brute_force_login]
    10:00:25  auth.log:12       (context) Connection closed
  Why:   Repeated failed logins (401) then a success (200) on /login from one IP — credentials guessed. Corroborated across sources with a successful login — breach confirmed.

[HIGH] 203.0.113.5 — attempted, no breach (cross-source: auth.log + webserver.log)
  What:  repeated_forbidden_access — Multiple 403 Forbidden responses from one IP in a short window — access probing.
         path_traversal — Directory-traversal sequence or /etc/passwd reference in the request URI.
  When:  10:00:09 – 10:00:12
  Story: recon×6 → attempt
    10:00:09  auth.log:6        recon     Failed password for invalid user test
    10:00:09  webserver.log:9   recon     GET /admin → 403  [repeated_forbidden_access]
    10:00:10  auth.log:7        recon     Failed password for invalid user root
    10:00:10  webserver.log:10  recon     GET /admin/ → 403  [repeated_forbidden_access]
    10:00:11  auth.log:8        recon     Failed password for invalid user ubuntu
    10:00:11  webserver.log:11  recon     GET /admin/config → 403  [repeated_forbidden_access]
    10:00:12  webserver.log:12  attempt   GET /admin/../../../etc/passwd → 400  [path_traversal]
  Why:   Multiple 403 Forbidden responses from one IP in a short window — access probing. Directory-traversal sequence or /etc/passwd reference in the request URI. Corroborated across sources as reconnaissance; no successful login — attempted, not breached.

[HIGH] 10.0.0.88 — single-source
  What:  sqli_in_uri — SQL-injection keyword sequence in the request URI (UNION SELECT / DROP TABLE).
  When:  10:00:14 – 10:00:16
  Story: attempt×2
    10:00:14  webserver.log:14  attempt   GET /search?q=' UNION SELECT * FROM users-- → 200  [sqli_in_uri]
    10:00:16  webserver.log:16  attempt   GET /search?q=1; DROP TABLE users-- → 200  [sqli_in_uri]
  Why:   SQL-injection keyword sequence in the request URI (UNION SELECT / DROP TABLE).

[HIGH] johndoe — single-source
  What:  sensitive_file_access — Sudo read of a password-hash file (/etc/shadow) by a named user — flag for review: could be a legitimate admin action or an insider; verify the user.
  When:  10:00:15 – 10:00:15
  Story: lateral
    10:00:15  auth.log:9        lateral   sudo COMMAND=/bin/cat /etc/shadow  [sensitive_file_access]
  Why:   Sudo read of a password-hash file (/etc/shadow) by a named user — flag for review: could be a legitimate admin action or an insider; verify the user.

[MEDIUM] 172.16.0.20 — single-source
  What:  recon_path_scan — Burst of distinct paths returning 403/404 from one IP — automated path/recon scanning.
  When:  10:00:18 – 10:00:19
  Story: recon×6
    10:00:18  webserver.log:19  recon     GET /admin → 403  [recon_path_scan]
    10:00:18  webserver.log:20  recon     GET /phpmyadmin → 404  [recon_path_scan]
    10:00:18  webserver.log:21  recon     GET /wp-admin → 404  [recon_path_scan]
    10:00:18  webserver.log:22  recon     GET /administrator → 404  [recon_path_scan]
    10:00:19  webserver.log:23  recon     GET /.env → 404  [recon_path_scan]
    10:00:19  webserver.log:24  recon     GET /config.php → 404  [recon_path_scan]
  Why:   Burst of distinct paths returning 403/404 from one IP — automated path/recon scanning.

--- NOT FLAGGED (reviewed) ---
[REVIEWED] 192.168.1.14 — looks like SQL injection (apostrophe in query)
  Evidence: webserver.log:15  GET /search?q=O'Brien → 200
  Reason:   Apostrophe in the surname O'Brien, not injection. The SQLi rule matches injection structure (UNION SELECT / DROP TABLE), not a stray quote.

[REVIEWED] deploy — looks like privileged ssh + sudo
  Evidence: auth.log:10  Accepted publickey for deploy
  Evidence: auth.log:11  sudo COMMAND=/bin/systemctl restart nginx
  Reason:   Key-authenticated (publickey, not password) admin session running a known ops command (systemctl restart nginx) — legitimate, not an intrusion.

[REVIEWED] 10.0.0.99 — looks like brute force (repeated POSTs)
  Evidence: webserver.log:28  POST /api/users → 200
  Evidence: webserver.log:29  POST /api/users → 200
  Evidence: webserver.log:30  POST /api/users → 200
  Evidence: webserver.log:31  POST /api/users → 200
  Evidence: webserver.log:32  POST /api/users → 429
  Reason:   Repeated POSTs ending in 429 (throttled), not 401. This is rate limiting, not failed authentication.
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
  drops into a pipeline unchanged. A minimal `Jenkinsfile` *would* sketch the shape
  (build → run the analyzer on a log artifact → publish the report → fail the stage on a
  high-severity finding); it is described here rather than committed, since production
  wiring is out of scope.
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
├── parser.py             # P1: Apache + syslog line parsers → normalized Events
├── detector.py           # P2: config-driven detection engine (regex/threshold/sequence)
├── correlator.py         # P3: cross-file join by actor + per-actor attack story
├── reporter.py           # P4: grouped, severity-sorted report + "why NOT flagged"
├── rules.yaml            # detection rules + dismissals (configuration, not code)
├── requirements.txt      # pinned deps (pytest, PyYAML)
├── conftest.py           # makes `import analyze` resolve from tests/
├── CLAUDE.md             # working protocol + golden dataset (steers the build)
├── PROGRESS.md           # build checklist & schedule
├── sample-logs/          # webserver.log (Apache) + auth.log (syslog)
├── tests/                # table-driven pytest: positive, negative, malformed, E2E
└── docs/
    ├── TESTING.md        # test matrix + manual verification procedure
    └── ai-history/       # development transcripts (how the work was done)
```