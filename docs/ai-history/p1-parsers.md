# P1 — Parsers (Apache access log + syslog auth log)

> Planning-terminal output. **Parsing only — detect NOTHING** (detection is P2).
> Every regex/strptime claim below was verified by running it against the real lines in `sample-logs/` (output: webserver 32 parsed / 1 skipped; auth 12 parsed / 0 skipped). Not asserted from memory.
>
> **Build-terminal note:** the harness restricted plan-mode edits to this file. Per CLAUDE.md's plan→file→build bridge, copy this content to `.claude/plans/p1-parsers.md` in the repo before the build terminal reads it (the planning terminal can write that doc once plan mode exits).

---

## Context — why this change

P0 left `analyze.py` as argparse + four phase-tagged TODO stubs and `rules: []`. Nothing reads the logs yet. P1 builds the foundation everything else stands on: turn each raw log line into a **normalized event** with **provenance**, across two different formats, without crashing on garbage. P2 (detection) and P3 (correlation) consume these events; if the parser loses a field or reconciles two schemas badly, those phases inherit the debt. So P1's job is one shared event shape, two format parsers, and a malformed-line policy that counts rather than crashes.

Decisions locked with the reviewer this session:
1. **Record shape:** core-6 fields + a `fields: dict` payload (not a flat all-optional dataclass).
2. **Layout:** new flat module `parser.py` (the P0 "split deferred to P1" moment), imported by `analyze.py`.
3. **P1 scope:** wire `main()` to a per-file parse summary (still detects nothing).

---

## The normalized event record

One shape for both formats (so P3 correlation never reconciles two schemas):

```python
@dataclass(frozen=True)
class Event:
    source_file: str      # provenance: "webserver.log" / "auth.log"
    line_no: int          # provenance: 1-based line number
    raw_line: str         # provenance: kept verbatim as evidence for the P4 report
    timestamp: datetime   # tz-aware, UTC
    kind: str             # enumerated, see table below
    actor: str            # source IP when present, else username — primary correlation key
    fields: dict          # format-specific parsed payload (P2 detection consumes this)
```

`actor` is the **correlation spine**: IP where one exists, username where one doesn't.

### Event kinds and their `fields`

| `kind` | Source line shape | `actor` | `fields` keys | Golden tie-in |
|--------|-------------------|---------|---------------|---------------|
| `http_request` | any Apache line | `ip` | `ip, method, uri, protocol, status:int, size:int\|None` | D1 D3 D4, F1 F4 |
| `ssh_auth_failure` | `Failed password for [invalid user] U from IP …` | `ip` | `user, ip, port, method:"password", invalid_user:bool` | D1 D2 |
| `ssh_auth_success` | `Accepted password\|publickey for U from IP …` | `ip` | `user, ip, port, method:"password"\|"publickey"` | D1, **F2** |
| `sudo_command` | `sudo: U : TTY=… ; USER=T ; COMMAND=C` | **`user`** (no IP) | `user, target_user, command, tty, pwd` | **D5**, F2 |
| `ssh_connection_closed` | `Connection closed by IP port P [preauth]` | `ip` | `ip, port` | — |

Why `actor=ip` for sshd lines even though a username is present: D1 (`10.0.0.50`) and D2 (`203.0.113.5`) must correlate **by IP** with the webserver findings — the IP is the join key, so it is the actor; the username (`admin`, `test`, `deploy`) is preserved in `fields` for the report and for the F2 distinction. D5 (`johndoe` running `cat /etc/shadow`) has **no IP** — the actor is the user, exactly the "OR username" branch.

---

## Parsing approach (regex vs split) + rationale

### Apache (common log format) — one anchored regex, then a controlled split

```python
APACHE = re.compile(
    r'^(?P<ip>\S+) (?P<ident>\S+) (?P<authuser>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)\s*$'
)
```

**Why regex, not `line.split()`:** two fields contain internal spaces — the bracketed timestamp `[03/Jul/2025:10:00:01 +0000]` and the quoted request. A whitespace split mis-tokenizes both. The regex anchors on `[...]` and `"..."`, and crucially `"(?P<request>[^"]*)"` captures the **entire** request between the double quotes — internal spaces, semicolons, and apostrophes included.

**Then split the request only** (the field the reviewer specified — first token = method, last = `HTTP/x.y`, middle = full URI):

```python
parts = request.split(" ")
method   = parts[0]
protocol = parts[-1]
uri      = " ".join(parts[1:-1])   # NOT parts[1] — preserves spaces inside the URI
```

Verified on the real lines:
- L14 → `uri = "/search?q=' UNION SELECT * FROM users--"` (D3)
- L15 → `uri = "/search?q=O'Brien"` (F1 — apostrophe parses cleanly, **no error**)
- L16 → `uri = "/search?q=1; DROP TABLE users--"` (D3 second payload)
- L12 → `uri = "/admin/../../../etc/passwd"`, status 400 (D2)
- L32 → status `429` parsed as int (F4 — the parser exposes the status; *distinguishing* 429 from 401 is P2)

`size`: `int(size)` when digits, `None` for a literal `-` (defensive — all sizes are numeric in this dataset). `status`: `int`.
Timestamp: `datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")` → tz-aware UTC.

### Syslog (auth.log) — base regex + per-shape sub-regex on the message

```python
SYSLOG = re.compile(
    r'^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) '
    r'(?P<proc>\w+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$'
)
# dispatched on proc + stripped msg:
SSH_FAIL  = r'^Failed password for (?:(?P<invalid>invalid user) )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$'
SSH_OK    = r'^Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$'
SSH_CLOSE = r'^Connection closed by (?P<ip>\S+) port (?P<port>\d+)(?: \[preauth\])?$'
SUDO      = r'^(?P<user>\S+) : TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$'
```

Notes proven against the data:
- **`msg` is stripped before sub-matching** — `sudo` pads the username (`sudo:    johndoe : …`); `.strip()` then the `SUDO` regex handles it. (Verified: L9 → `user=johndoe`, L11 → `user=deploy`.)
- **`(?:(?P<invalid>invalid user) )?`** captures the user-enumeration prefix; `invalid_user=bool(m["invalid"])`. (Verified: L6–8 `test/root/ubuntu`, `invalid_user=True` = D2.)
- **`password|publickey` kept distinct** in `SSH_OK` — `fields["method"]` carries it. (Verified: L10 `deploy` → `publickey` = F2; do not collapse to a generic "accepted".)
- **`[preauth]` suffix** is optional-matched in `SSH_CLOSE` (L12).

**Stated assumption (syslog has no year, no timezone):** assume **year = 2025** and **timezone = UTC**, consistent with `webserver.log`. This is recorded as an explicit module-level constant + comment, not hidden. (English month abbreviations assumed for `%b`, i.e. C locale — also stated.)

**Timestamp, platform-independent (avoids the glibc-only `%e`):**
```python
month, day, clock = ts.split()                       # split() collapses the padded "Jul  3"
datetime.strptime(f"{month} {day} {clock} 2025 +0000", "%b %d %H:%M:%S %Y %z")
```
`%d` parses the single-digit day `3` after normalization (verified: `Jul  3 10:00:03` → `2025-07-03T10:00:03+00:00`). Both parsers therefore emit **tz-aware UTC** datetimes — directly comparable for P3.

### Format dispatch — per line, filename-agnostic

`parse_line(raw, line_no, source_file)` tries the Apache regex, then the syslog regex; whichever matches wins; **neither → return `None`** (= unparseable). Both regexes are `^`-anchored and the formats are structurally disjoint (Apache starts with an IP, syslog with `Mon DD HH:MM:SS`), so there is no cross-matching. This decouples parsing from the CLI argument order/filenames and makes F3 fall out naturally (the malformed line matches neither). `source_file` is still recorded from the caller for provenance. *(Scaling note for the README: at high volume, detect format once per file from a sample instead of trying both per line.)*

---

## Malformed-line handling (F3) + lazy reading + the skipped count

```python
@dataclass
class ParseStats:
    parsed: int = 0
    skipped: int = 0

def iter_events(path: Path, stats: ParseStats) -> Iterator[Event]:
    with path.open() as f:
        for line_no, raw in enumerate(f, 1):       # lazy: one line at a time, never slurps
            line = raw.rstrip("\n")
            if not line.strip():
                continue                            # blank line: ignored, NOT counted as skipped
            event = parse_line(line, line_no, path.name)
            if event is None:
                stats.skipped += 1                  # F3: malformed/unparseable — count, do not crash
                continue
            stats.parsed += 1
            yield event
```

- **Detection of malformed:** a line that matches neither format regex → `parse_line` returns `None` → counted in `stats.skipped`. L26 `[MALFORMED ENTRY - system restart` is the canonical case (verified: skipped, no exception).
- **Counting + laziness tension:** a generator can't cleanly `return` a tally (it would surface only via `StopIteration.value`). Resolution: caller owns a mutable `ParseStats` passed in; the generator stays lazy and mutates it; counts are correct once the generator is fully consumed. `parse_line` stays a **pure, I/O-free function** — the main unit-test surface.
- **Blank lines** are silently skipped (not counted) — `skipped` means "malformed", which is the number the report/summary should surface.

---

## `main()` wiring (P1 scope: parse summary only — still detects nothing)

Replace the P1 TODO in `analyze.py` with: for each input path, drive `iter_events` to exhaustion and print a per-file summary; keep the P2/P3/P4 TODOs; return 0.

```
$ python analyze.py sample-logs/webserver.log sample-logs/auth.log
webserver.log: 32 events parsed, 1 line skipped
auth.log:      12 events parsed, 0 lines skipped
(no detection yet — P2)
```

Keeps the P0 smoke test green (`main(...) == 0`) and proves the generator + stats end-to-end.

---

## Files to change

| File | Change |
|------|--------|
| `parser.py` *(new)* | `Event`, `ParseStats`, `parse_apache_line`, `parse_syslog_line`, `parse_line` (dispatcher), `iter_events`. Module-level constants for the assumed year/UTC + a comment stating the assumption. |
| `analyze.py` | Import from `parser`; replace the P1 TODO in `main()` with the parse-summary loop; leave P2–P4 TODOs. |
| `tests/test_parser.py` *(new)* | Table-driven positive + F3 negative + integration tests (below). |

---

## Exact pytest cases (table-driven, against the real `sample-logs/` lines)

All assertions use verbatim lines from the sample logs. `UTC = datetime(...tzinfo=timezone.utc)`.

### A. Apache positives — `parse_apache_line` / `parse_line` (parametrized)

| # | Real line (verbatim) | Assert | Golden |
|---|----------------------|--------|--------|
| A1 | `192.168.1.10 - - [03/Jul/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234` | kind=`http_request`, actor=`192.168.1.10`, method=`GET`, uri=`/index.html`, protocol=`HTTP/1.1`, status=`200`, size=`1234`, ts=`2025-07-03T10:00:01+00:00` | baseline |
| A2 | `10.0.0.50 - - [03/Jul/2025:10:00:03 +0000] "POST /login HTTP/1.1" 401 54` | method=`POST`, uri=`/login`, status=`401`, actor=`10.0.0.50` | D1 |
| A3 | `10.0.0.88 - - [03/Jul/2025:10:00:14 +0000] "GET /search?q=' UNION SELECT * FROM users-- HTTP/1.1" 200 54` | **uri=`/search?q=' UNION SELECT * FROM users--`**, method=`GET`, protocol=`HTTP/1.1` — the spaces-in-request proof | D3 |
| A4 | `192.168.1.14 - - [03/Jul/2025:10:00:15 +0000] "GET /search?q=O'Brien HTTP/1.1" 200 2341` | parses without error; uri=`/search?q=O'Brien` — apostrophe clean | **F1** (parse only) |
| A5 | `10.0.0.88 - - [03/Jul/2025:10:00:16 +0000] "GET /search?q=1; DROP TABLE users-- HTTP/1.1" 200 54` | uri=`/search?q=1; DROP TABLE users--` | D3 |
| A6 | `203.0.113.5 - - [03/Jul/2025:10:00:12 +0000] "GET /admin/../../../etc/passwd HTTP/1.1" 400 0` | uri=`/admin/../../../etc/passwd`, status=`400` | D2 |
| A7 | `10.0.0.99 - - [03/Jul/2025:10:00:24 +0000] "POST /api/users HTTP/1.1" 429 32` | status=`429` (int), actor=`10.0.0.99` | **F4** (parse only) |

> A4/A7 prove the parser **exposes** the fields F1/F4 detection needs (apostrophe URI, 429 status); the actual non-trigger is asserted in P2.

### B. Syslog positives — `parse_syslog_line` / `parse_line` (parametrized)

| # | Real line (verbatim) | Assert | Golden |
|---|----------------------|--------|--------|
| B1 | `Jul  3 10:00:03 server sshd[1234]: Failed password for admin from 10.0.0.50 port 52341 ssh2` | kind=`ssh_auth_failure`, actor=`10.0.0.50`, user=`admin`, method=`password`, invalid_user=`False`, ts=`2025-07-03T10:00:03+00:00` (proves year+UTC injection + space-padded day) | D1 |
| B2 | `Jul  3 10:00:07 server sshd[1234]: Accepted password for admin from 10.0.0.50 port 52345 ssh2` | kind=`ssh_auth_success`, method=`password`, user=`admin`, actor=`10.0.0.50` | D1 (breach) |
| B3 | `Jul  3 10:00:09 server sshd[1235]: Failed password for invalid user test from 203.0.113.5 port 44123 ssh2` | kind=`ssh_auth_failure`, **invalid_user=`True`**, user=`test`, actor=`203.0.113.5` | D2 (enum) |
| B4 | `Jul  3 10:00:15 server sudo: johndoe : TTY=pts/0 ; PWD=/home/johndoe ; USER=root ; COMMAND=/bin/cat /etc/shadow` | kind=`sudo_command`, **actor=`johndoe` (username, no IP)**, target_user=`root`, command=`/bin/cat /etc/shadow` | **D5** |
| B5 | `Jul  3 10:00:18 server sshd[1240]: Accepted publickey for deploy from 192.168.1.100 port 39281 ssh2` | kind=`ssh_auth_success`, **method=`publickey`** (≠ password), user=`deploy`, actor=`192.168.1.100` | **F2** |
| B6 | `Jul  3 10:00:20 server sudo: deploy : TTY=pts/1 ; PWD=/var/www ; USER=root ; COMMAND=/bin/systemctl restart nginx` | kind=`sudo_command`, actor=`deploy`, command=`/bin/systemctl restart nginx` | F2 |
| B7 | `Jul  3 10:00:25 server sshd[1245]: Connection closed by 10.0.0.50 port 52345 [preauth]` | kind=`ssh_connection_closed`, actor=`10.0.0.50` | — |

### C. F3 / malformed — negatives (the "does not crash" guarantee)

| # | Input | Assert |
|---|-------|--------|
| C1 | `parse_line("[MALFORMED ENTRY - system restart", 26, "webserver.log")` | returns `None` (the literal L26) |
| C2 | `parse_line("", n, f)` and `parse_line("   ", n, f)` | return `None` (don't raise) |
| C3 | `parse_line("totally not a log line", n, f)` | returns `None` |

### D. Integration — `iter_events` over the real files (lazy + count + no crash)

| # | Action | Assert |
|---|--------|--------|
| D-int1 | consume `iter_events(Path("sample-logs/webserver.log"), stats)` fully | **32 events**, `stats.parsed==32`, `stats.skipped==1`, no exception (F3 in situ); all yielded events have kind `http_request` |
| D-int2 | consume `iter_events(Path("sample-logs/auth.log"), stats)` fully | **12 events**, `stats.parsed==12`, `stats.skipped==0`; the five expected kinds all appear |
| D-int3 | (laziness sanity) `iter_events(...)` returns a generator; `next()` yields the first event before the file is exhausted | confirms line-by-line, not slurped |

Counts (32/1 and 12/0) were verified by running the real parser over the files this session.

### Self-Validation Protocol mapping (per CLAUDE.md)
- **Coverage stated:** every D/F item above names the line it fires on (D1–D5) or must parse-cleanly without erroring (F1, F4) or must not crash on (F3). D-detection logic itself is deliberately **out of P1** (it's P2) — P1 only guarantees the fields are present and correct.
- **Golden-checked:** no D-line is dropped (32+12 parse), no F-line errors (F1 apostrophe parses; F4 429 parsed; F3 skipped+counted; F2 publickey kept distinct).
- **Tests written + run:** tables A–D above. Build terminal runs `pytest` and pastes the green result.
- **Uncertainty flagged:** the syslog **year/UTC assumption** is the one judgment call — stated explicitly in code + README, not silently chosen.

---

## Verification (build terminal runs this)

1. `pytest -q` → all of A–D green plus the 2 existing P0 smoke tests.
2. `python analyze.py sample-logs/webserver.log sample-logs/auth.log` → prints `webserver.log: 32 events parsed, 1 line skipped` / `auth.log: 12 events parsed, 0 lines skipped`, exit 0.
3. Spot-check: `python -c "from parser import parse_line; print(parse_line('192.168.1.14 - - [03/Jul/2025:10:00:15 +0000] \"GET /search?q=O\'Brien HTTP/1.1\" 200 2341', 15, 'webserver.log').fields['uri'])"` → `/search?q=O'Brien`.

## Out of scope for P1 (do not build)
- Any detection (D1–D5 logic), any F-trap *decisioning* (F1/F4 non-trigger), correlation (P3), report formatting (P4), `rules.yaml` population. P1 stops at "every line is a correct `Event` (or a counted skip)."

## End-of-session cycle (CLAUDE.md)
Tests green → update CLAUDE.md Current Status + Session Log (P1, Golden coverage: parsers done, D/F *detection* still ☐) → tick PROGRESS.md P1 boxes → data-hygiene glance → `/export` transcript → commits: `feat(parser): …` (parser.py + Event), `test(parser): …` (table-driven A–D), `feat(cli): wire parse summary into main`.
