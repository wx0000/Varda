# P2 — Detection Engine (config-driven rules)

> Plan written by the PLANNING terminal. The BUILD terminal reads this file; the
> two do not share context. Build against this, follow the Self-Validation
> Protocol in `CLAUDE.md`, commit per logical step.

---

## Context

P0 (scaffold) and P1 (parsers) are done and committed. `parser.py` emits a single
normalized `Event` (`source_file, line_no, raw_line, timestamp, kind, actor,
fields`) for both Apache and syslog lines; `iter_events()` reads lazily, skips +
counts the malformed line (F3), never crashes. Tests are green (24 passed).

P2 adds **detection**: turn the event stream into security **findings** using
rules whose thresholds / patterns / severities live in `rules.yaml` — **never
hardcoded**. The core engine must not change when a rule or threshold changes.

**Scope of this phase (only this):**
- Detection of D1–D5, each backed by a real log line.
- F1 / F2 / F4 are first-class **non-triggers** (structurally cannot fire).
- A rule engine dispatching on `type: regex | threshold | sequence`.
- A `Finding` object that P3/P4 will consume.

**Explicitly out of scope (do not build here):**
- **P3 correlation** — joining web + auth findings by IP. The ssh-side signals
  (failed→accepted for 10.0.0.50; `invalid user` enumeration for 203.0.113.5)
  are *correlation inputs*, already tagged by the parser as
  `ssh_auth_failure` / `ssh_auth_success`. **Do not add ssh-side detection rules
  in P2** — they are P3's raw material, not P2 findings.
- **P4 report** — the polished what/where/when/why/severity output. The E2E gate
  (`tests/test_end_to_end.py`) stays `skip`-marked until P4. P2 may print a
  minimal interim findings dump only.

Detection reads `Event.fields` only — it **never re-parses `raw_line`** (the
parser already preserves the full URI with internal spaces; proven by A3/A5).

---

## Adversarial stress-test (done against the real sample-logs, not from memory)

Each rule reduced to its **selector universe** first (what reaches the rule),
then fire / no-fire checked line-by-line. Selector scoping does most of the
F-trap exclusion. Result below is the contract the tests encode.

| Rule (type) | FIRES on (golden) | Exact line(s) | MUST NOT fire on | Why it structurally can't |
|---|---|---|---|---|
| `brute_force_login` (sequence) | **D1** 10.0.0.50 | web L3–L6 `401` `/login` → L7 `200` | **F4** 10.0.0.99 | uri ≠ `/login` (excluded) **and** 0×401 (statuses 200×4,429). Keys on **401 count**, not "repeated POSTs". |
| `sqli_in_uri` (regex) | **D3** 10.0.0.88 | web L14 `UNION SELECT`, L16 `DROP TABLE` | **F1** 192.168.1.14 | L15 `/search?q=O'Brien` has no keyword **pair**; pattern never keys on a bare `'`. |
| `path_traversal` (regex) | **D2** 203.0.113.5 | web L12 `/admin/../../../etc/passwd` | (none benign) | only line with `../` or `/etc/passwd`. |
| `repeated_forbidden_access` (threshold) | **D2 probing** 203.0.113.5 | web L9–L11 (3×`403`) | 172.16.0.20 | 172.16.0.20 has only **1×403** (L19); rest are 404 → < count 3. |
| `recon_path_scan` (threshold, distinct) | **D4** 172.16.0.20 | web L19–L24 (6 distinct 403/404) | 203.0.113.5; **F4** 10.0.0.99 | 203.0.113.5 = 3 distinct < 5; F4 = wrong statuses **and** 1 distinct path. |
| `sensitive_file_access` (regex) | **D5** johndoe | auth S9 `cat /etc/shadow` | **F2** deploy | S11 `systemctl restart nginx` lacks `/etc/shadow`; keys on the **file**, not on "any sudo". S10 publickey isn't a `sudo_command` at all. |

**Orthogonality:** `repeated_forbidden_access` (403-only) and `recon_path_scan`
(distinct 403/404) never both fire on one IP — 203.0.113.5 → former, 172.16.0.20
→ latter. The 9 other benign lines (L1,2,8,13,17,18,25,27,33) match nothing.
F3 (L26) is dropped by the parser before detection runs.

---

## `rules.yaml` — filled (the whole file)

```yaml
# Detection rules. The engine dispatches on `type`; thresholds/patterns/severities
# live here, not in code. Every rule maps to a real line in sample-logs/.
rules:
  # D1 — credentials guessed: repeated 401s then a 200 on /login from one IP.
  - name: brute_force_login
    type: sequence
    severity: high
    description: "Repeated failed logins (401) then a success (200) on /login from one IP — credentials guessed."
    selector:
      kind: http_request
      where:
        uri: /login
    sequence:
      failure_status: 401
      success_status: 200
      min_failures: 3
      window_seconds: 60

  # D3 — SQL injection keyword sequence in the request URI.
  - name: sqli_in_uri
    type: regex
    severity: high
    description: "SQL-injection keyword sequence in the request URI (UNION SELECT / DROP TABLE)."
    selector:
      kind: http_request
    field: uri
    pattern: "(?i)(union\\s+select|drop\\s+table)"

  # D2 — directory traversal / system-file reference in the URI.
  - name: path_traversal
    type: regex
    severity: high
    description: "Directory-traversal sequence or /etc/passwd reference in the request URI."
    selector:
      kind: http_request
    field: uri
    pattern: "(?i)(\\.\\./|/etc/passwd)"

  # D2 (companion) — the 403 probing run that precedes the traversal.
  - name: repeated_forbidden_access
    type: threshold
    severity: medium
    description: "Multiple 403 Forbidden responses from one IP in a short window — access probing."
    selector:
      kind: http_request
      where:
        status: 403
    threshold:
      count: 3
      window_seconds: 10

  # D4 — recon: a burst of distinct error-returning paths from one IP.
  - name: recon_path_scan
    type: threshold
    severity: medium
    description: "Burst of distinct paths returning 403/404 from one IP — automated path/recon scanning."
    selector:
      kind: http_request
      where:
        status_in: [403, 404]
    distinct: uri
    threshold:
      count: 5
      window_seconds: 5

  # D5 — privileged read of a password-hash file via sudo.
  - name: sensitive_file_access
    type: regex
    severity: medium
    description: "Sudo command touching a password-hash file (/etc/shadow) — privileged sensitive-file read."
    selector:
      kind: sudo_command
    field: command
    pattern: "(?i)/etc/(shadow|gshadow)"
```

### Engine ⇄ rule mapping (rationale per type)

- **regex** (`sqli_in_uri`, `path_traversal`, `sensitive_file_access`) — a
  **single line is dispositive**; no time/count context needed. `re.search` on
  one named field of selected events. One finding per matching event (so D3
  yields **two** findings — L14 + L16).
- **threshold** (`repeated_forbidden_access`, `recon_path_scan`) — the signal is
  **volume in a window**, not any single line. Group selected events by `actor`,
  slide a `window_seconds` window, fire at `count`. Optional `distinct: <field>`
  counts unique values (recon: distinct paths, so repeated same-path can't trip
  it — that's the F4 safety).
- **sequence** (`brute_force_login`) — the signal is **ordered state**: N
  failures *then* a success. Group by `actor`, sort by time, require
  `min_failures` × `failure_status` before a `success_status` within window.

### Severity justification (traceable, not vibes)

| Rule | Severity | Justification |
|---|---|---|
| brute_force_login | high | failure→success = a **confirmed** credential compromise. |
| sqli_in_uri | high | active injection against the DB. |
| path_traversal | high | attempt to read a system file outside web root. |
| repeated_forbidden_access | medium | probing, no breach yet. |
| recon_path_scan | medium | automated reconnaissance, pre-attack. |
| sensitive_file_access | medium | privileged read by a *named* user — could be legit admin or insider → **review**, not block. |

---

## Engine design — new `detector.py`

```python
@dataclass(frozen=True)
class Finding:
    rule: str                     # rule name (e.g. "sqli_in_uri")
    severity: str                 # low | medium | high (from the rule)
    actor: str                    # IP or username — the P3 correlation key
    description: str              # from the rule
    timestamp: datetime           # earliest evidence event (for P4 sorting)
    events: tuple[Event, ...]     # evidence: carries raw_line / line_no for the report
```

Functions (all pure, deterministic — no clock/network/random):

- `load_rules(path) -> list[dict]` — `yaml.safe_load`; validate each rule has
  `name`, `type`, `severity`; precompile regex patterns once. Raise a clear
  error on an unknown `type` (fail loud on a bad config, not silently).
- `_selected(events, selector) -> Iterator[Event]` — filter by `kind` and the
  optional `where` predicates. Support exactly the predicates the rules use:
  `status: N` (equals), `status_in: [...]` (membership), field equality on
  `uri` / `method`. Keep the predicate set small and table-driven so new rules
  need no engine edits.
- `apply_regex(events, rule) -> list[Finding]` — `re.search(pattern,
  event.fields[field])` per selected event → one Finding each.
- `apply_threshold(events, rule) -> list[Finding]` — group selected by `actor`,
  sort by ts; sliding window; count raw events, or unique `distinct` values if
  set; fire once per actor on the first qualifying window (evidence = that
  window's events).
- `apply_sequence(events, rule) -> list[Finding]` — group selected by `actor`,
  sort by ts; for each `success_status` event, count preceding
  `failure_status` events within `window_seconds`; fire if `>= min_failures`.
- `detect(events, rules) -> list[Finding]` — dispatch by `type`, concat,
  deterministic order (rule order, then timestamp). **No detection logic lives
  outside the rules** — `detect(events, [])` returns `[]`.

**`analyze.py` wiring (minimal — report is P4):** load `--config` rules, collect
events (existing `iter_events`), call `detect`, print a terse interim list
(`rule · severity · actor · evidence line`) under the existing parse summary.
`main()` still returns 0; the existing smoke test stays green. Do **not** unskip
the E2E gate.

Files touched: **new** `detector.py`, `tests/test_detector.py`; **populate**
`rules.yaml`; **edit** `analyze.py` (wire detection); update `requirements.txt`
only if PyYAML isn't already pinned (it is: `PyYAML==6.0.2`).

---

## Tests — `tests/test_detector.py` (table-driven, real lines)

Fixtures load the **real shipped `rules.yaml`** (proving config drives behavior)
and run `detect()` over the real `sample-logs/` events. Helpers:
`actors_for(name)`, `findings_for_actor(actor)`.

**Positive — one per D (must detect):**
- `test_d1_brute_force` — `10.0.0.50` in `actors_for("brute_force_login")`.
- `test_d3_sqli` — `10.0.0.88` in `actors_for("sqli_in_uri")` **and exactly 2**
  sqli findings (L14 + L16 — "two distinct payloads").
- `test_d2_traversal` — `203.0.113.5` in `actors_for("path_traversal")`,
  evidence uri contains `/etc/passwd`.
- `test_d2_probing` — `203.0.113.5` in `actors_for("repeated_forbidden_access")`.
- `test_d4_recon` — `172.16.0.20` in `actors_for("recon_path_scan")`.
- `test_d5_sensitive_file` — `johndoe` in `actors_for("sensitive_file_access")`,
  evidence command contains `/etc/shadow`.

**Negative — one per F (first-class; the maturity signal):**
- `test_f1_obrien_not_sqli` — `192.168.1.14` **not** in `sqli_in_uri` actors;
  stronger: `192.168.1.14` produces **no finding at all**.
- `test_f4_429_not_brute_force` — `10.0.0.99` **not** in `brute_force_login`
  actors; stronger: `10.0.0.99` triggers **no rule** at all.
- `test_f2_deploy_not_flagged` — `deploy` **not** in `sensitive_file_access`
  actors; stronger: `deploy` triggers **no rule** at all.

**Engine / robustness:**
- `test_no_rules_no_findings` — `detect(events, []) == []` (proves nothing is
  hardcoded — the engine is purely config-driven).
- `test_detect_does_not_crash_on_full_stream` — runs over all events (incl.
  around the skipped malformed line) without raising.
- Unit table-tests with verbatim lines, isolating each engine type:
  - regex: 3 crafted Events (UNION / DROP / O'Brien) → 2 fire, O'Brien none.
  - sequence: 10.0.0.50 `/login` events fire; 10.0.0.99 `/api/users` 200/429
    events do **not** (proves the 401-count + path keys, both).
  - threshold: 172.16.0.20 burst fires recon; 203.0.113.5's 3 paths do **not**
    reach the recon threshold.

Determinism: timestamps come from parsed events; windows are computed from event
times — no wall-clock, no randomness, no network.

---

## Flagged decisions (human to confirm — I made a call, state your override)

1. **D5 severity = `medium`.** Golden says "Medium/High". I chose medium: a
   *named* user reading a sensitive file is ambiguous (legit admin vs insider) →
   review, not a confirmed breach. Bump to `high` in one line if you'd rather
   over-alert. *(My lean: medium — the report's "why" carries the nuance.)*
2. **SQLi pattern kept narrow** (`union select | drop table` — the two real
   payload families). Honors "no speculative detections". The regex **is** the
   extension point: adding `insert\s+into`, `delete\s+from`, `or\s+1=1`, etc. is
   a one-line config change — but each addition must re-run the F1 non-trigger
   test. *(My lean: ship narrow, list the rest in README future-work.)*
3. **`repeated_forbidden_access` kept as a separate rule** = the configurable
   representation of D2's "preceding /admin probing (403s)". It's grounded in
   real lines L9–L11 and feeds the P3 attack story (probe → traverse). *(My
   lean: keep it; it's the run-up half of D2.)*

---

## Verification (run before committing P2)

1. `pytest -q` → all green: 6 D-positives + 3 F-negatives + engine/robustness +
   the existing 24 P1/P0 tests. (E2E gate stays skipped.)
2. `python analyze.py sample-logs/webserver.log sample-logs/auth.log` → prints
   the parse summary **and** an interim findings list; eyeball that 10.0.0.50,
   10.0.0.88, 203.0.113.5, 172.16.0.20, johndoe appear and 192.168.1.14 /
   deploy / 10.0.0.99 do **not**.
3. Config-drive proof: temporarily bump `brute_force_login.min_failures` to 99
   in `rules.yaml`, re-run → D1 finding disappears with **no code change**;
   revert. (Demonstrates thresholds live in YAML.)
4. Definition of Done (`CLAUDE.md`): coverage stated ✓ (table above),
   golden-checked ✓, tests written+run ✓, nothing hardcoded ✓, output still
   actionable ✓, conventional commits prepared (`feat(detect):`,
   `test(detect):`, `feat(cli):`, `docs(p2):`).

---

## Suggested commit sequence (story-telling history)

1. `feat(detect): add config-driven rule engine (regex/threshold/sequence) + Finding`
2. `feat(rules): add D1–D5 detection rules to rules.yaml`
3. `test(detect): D1–D5 positives + F1/F2/F4 negatives + config-drive proof`
4. `feat(cli): wire detection into analyze.py (interim findings output)`
5. `docs(p2): update CLAUDE.md status + PROGRESS.md checkboxes`
