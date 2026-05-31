# P3 — Cross-file correlation & per-IP attack story

> Planning terminal output. Build terminal reads this file (the two terminals
> share no context — this is the bridge). Scope: **correlation only**. No P4
> report formatting (prose, grouping-for-display, "why NOT flagged" text).

---

## Context — why this change

P2 emits 7 independent `Finding`s, each tied to one source file. But D1 and D2
are the same attacker acting on **both** files, and the value of this tool is the
join: a brute force on `webserver.log` plus a `Failed→Accepted` ssh run on
`auth.log` from the *same IP* is one **confirmed breach**, not two unrelated
alerts. P3 builds that join.

Two facts from the existing design make this clean:

1. `Event.actor` and `Finding.actor` share one key space — **source IP** for
   http/ssh events, **username** for sudo (`parser.py:145,169,178,182,196`).
   So grouping by `actor` links web + auth with no extra mapping.
2. The parser already tags the ssh side (`ssh_auth_failure` /
   `ssh_auth_success` / `ssh_connection_closed`, with `invalid_user`) but P2
   deliberately wrote **no ssh detection rules** — those events are P3's raw
   material, not findings. P3 pulls them in as *context*.

The deliverable is one structured **attack story per attacker**: a time-ordered,
phase-labeled, cross-source timeline + a `confirmed_breach` flag — the spine the
P4 report will render.

---

## New module: `correlator.py` (mirrors `parser.py` / `detector.py`)

### Data structures

```python
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
PHASE_ORDER    = {"recon": 0, "attempt": 1, "success": 2, "lateral": 3}
SSH_CONTEXT_KINDS = ("ssh_auth_failure", "ssh_auth_success", "ssh_connection_closed")

@dataclass(frozen=True)
class Step:
    phase: str | None           # recon|attempt|success|lateral, or None for unlabeled
    #                             context (e.g. ssh session teardown — see phase_of)
    event: Event                # carries source_file/line_no/raw_line/kind/fields/timestamp
    rules: tuple[str, ...]      # rule names this event is evidence for; () for ssh context

@dataclass(frozen=True)
class Correlation:
    actor: str                  # IP or username — the join key
    severity: str               # max severity across this actor's findings
    cross_source: bool          # timeline spans > 1 source_file
    confirmed_breach: bool       # an ssh_auth_success sits in this actor's timeline
    sources: tuple[str, ...]    # sorted distinct source files involved
    findings: tuple[Finding, ...]   # this actor's findings, time-sorted
    timeline: tuple[Step, ...]      # merged evidence + ssh context, deduped, time-sorted
    start: datetime
    end: datetime
```

### `correlate(findings, events) -> list[Correlation]`

Anchored on **findings** (benign actors never produce a story — see below).

1. **Group findings by actor** → `dict[str, list[Finding]]`.
2. **Index ssh context by actor**: `ctx[e.actor].append(e)` for every `e` in
   `events` with `e.kind in SSH_CONTEXT_KINDS`. *(This is the answer to "where do
   the ssh raw events enter" — they enter through `correlate`'s second argument,
   the full event stream, filtered to ssh kinds and matched by actor.)*
3. **Build an evidence→rules index** once:
   `rules_by_event[(source_file, line_no)] = {finding.rule, …}` over all findings.
4. **Per anchored actor**:
   - `evidence` = union of `f.events` across its findings, deduped by
     `(source_file, line_no)`.
   - `context` = `ctx.get(actor, [])`, deduped against evidence by the same key
     (defensive — P2 has no ssh rules, so no overlap today).
   - `timeline` = `sorted(evidence ∪ context, key=(timestamp, source_file, line_no))`
     wrapped as `Step(phase=phase_of(ev, rules), event=ev, rules=…)`. The
     `timestamp` sort is safe because **both formats emit tz-aware UTC** (verified
     below — a naive/aware mix would raise `TypeError`). At equal seconds
     `auth.log` sorts before `webserver.log`, so the auth/web pair interleaves
     deterministically.
   - `sources` = sorted distinct `source_file`; `cross_source = len(sources) > 1`.
   - `severity` = max member-finding severity via `SEVERITY_ORDER`.
   - `confirmed_breach = any(s.event.kind == "ssh_auth_success" for s in timeline)`.
   - `start/end` = first/last timeline timestamp.
5. Return sorted by `(-SEVERITY_ORDER[sev], start, actor)` (deterministic;
   final display sort is P4's call).

### Timestamp comparability — verified, no fix needed

The merged timeline sorts on `Event.timestamp`. If web events were tz-aware and
auth events tz-naive, `sorted()` on the mixed list would raise
`TypeError: can't compare offset-naive and offset-aware datetimes`. **Checked the
parser:** both helpers already return tz-aware UTC —
- `_apache_ts` → `…tzinfo=offset).astimezone(timezone.utc)` (`parser.py:104-106`)
- `_syslog_ts` → `datetime(…, tzinfo=timezone.utc)` (`parser.py:119-120`)

and the parser docstring states this contract explicitly (`parser.py:8-10`,
"both formats emit tz-aware UTC datetimes that P3 can compare directly"). So **no
parser change is required**. If this ever regresses, the fix belongs in those two
helpers (correlator must not patch timestamps). P3 adds a **regression-lock
test** (`test_mixed_timeline_sorts`) that a merged web+auth timeline sorts without
raising — failing loud if a future parser edit drops tz-awareness on either side.

### `phase_of(event, rules) -> str | None` — the attack-story classifier (lives here per design call)

Deterministic, keyed on event **kind + fields** first, rule membership only for
the web-attack recon/attempt split:

| Event | Phase | Why |
|---|---|---|
| `ssh_auth_success` | **success** | login landed |
| `ssh_auth_failure`, `invalid_user=True` | **recon** | user enumeration (D2 test/root/ubuntu) |
| `ssh_auth_failure`, `invalid_user=False` | **attempt** | guessing a real account (D1 admin) |
| `sudo_command` | **lateral** | post-access privileged action (D5 `/etc/shadow`) |
| `ssh_connection_closed` | **`None`** | session teardown (`[preauth]` close) — kept as context, **no attack phase** (tagging it `lateral` would inflate D1's story) |
| `http_request` ∈ `repeated_forbidden_access`/`recon_path_scan` | **recon** | probing / scanning |
| `http_request` ∈ `brute_force_login`, status 200 | **success** | the 200 after the 401s |
| `http_request` ∈ `brute_force_login`, status ≠ 200 | **attempt** | the 401 failures |
| `http_request` ∈ `sqli_in_uri`/`path_traversal` | **attempt** | active exploit attempt |
| any other evidence http_request | **attempt** | conservative default |

`RULE_PHASE = {"repeated_forbidden_access":"recon","recon_path_scan":"recon",
"sqli_in_uri":"attempt","path_traversal":"attempt"}`; `brute_force_login` splits
on status. `ssh_connection_closed` stays in the timeline as **unlabeled context**
(`phase=None`) so the session end is still visible without claiming lateral
movement.

**Trade-off (flagged, not hidden):** this is the one place the correlation engine
knows rule *names* — a small, deterministic, documented coupling. Cleaner
long-term: a `phase:` hint per rule in `rules.yaml` (config-driven), but the
`brute_force_login` sequence spans attempt→success in one rule, so it needs the
status split regardless. Deferring the config-hint to README future-work;
`phase_of` is the right size for P3.

---

## Single-source vs cross-source (and why benign actors vanish for free)

A `Correlation` exists **iff the actor has ≥1 Finding**. Consequences, all
verified against the real logs:

- **Cross-source** (`cross_source=True`): web finding **and** auth context for the
  same IP → 10.0.0.50, 203.0.113.5.
- **Single-source intact**: 10.0.0.88 (web only), 172.16.0.20 (web only),
  johndoe (auth only) — each still surfaces, anchored on its own findings, never
  dropped for lacking a cross-file pair.
- **Benign actors produce nothing** — no finding ⇒ no anchor ⇒ no story. This
  silently suppresses `deploy`, `192.168.1.100` (the publickey login behind F2),
  every browser IP, and `10.0.0.99` (F4 rate-limit). No extra allow-listing
  needed — the finding-anchor *is* the filter.

Context is scoped to `SSH_CONTEXT_KINDS` (not "all non-finding events for the
actor") on purpose: it pulls the auth-side narrative the parser flagged as
correlation input, without dragging benign web 200s (e.g. 172.16.0.20's
`GET / 200` on L18) into the story. Documented choice; widening it is future work.

---

## Adversarial trace against the REAL sample-logs (the self-check)

Anchored actors = exactly **5** correlations; benign IPs excluded.

| Actor | findings | + ssh context | sources | cross | breach | sev | story (phases by time) |
|---|---|---|---|---|---|---|---|
| **10.0.0.50** | brute_force_login | 4× ssh-fail(admin) + **ssh Accepted** + conn-closed | auth+web | **T** | **T** | high | attempt×8 → **success×2**  *(+ conn-close: unlabeled context)* |
| **203.0.113.5** | path_traversal + repeated_forbidden_access | 3× ssh-fail (**invalid** test/root/ubuntu) | auth+web | **T** | **F** | high | recon×6 → attempt |
| **10.0.0.88** | sqli ×2 | — | web | F | F | high | attempt×2 |
| **172.16.0.20** | recon_path_scan | — | web | F | F | medium | recon×6 |
| **johndoe** | sensitive_file_access | — | auth | F | F | high | lateral |

Key checks this proves:
- **D1 confirmed breach**: 10.0.0.50's timeline interleaves the web `POST /login`
  brute force with the ssh `Failed×4 → Accepted` run; the `ssh_auth_success` (auth
  L5) sets `confirmed_breach=True`. The `[preauth]` connection-close at :25 stays
  in the timeline as context but carries **no phase** — the attack arc ends at
  *success*, not an inflated *lateral*. Matches Golden "→ successful breach".
- **D2 correlated recon, NOT a breach**: 203.0.113.5's ssh failures are **all
  invalid-user** (no `ssh_auth_success`) → `confirmed_breach=False`. The flag
  cleanly separates D1 from D2 — exactly the Golden distinction.
- **No false story**: every benign actor (deploy / 192.168.1.100 / browsers /
  10.0.0.99) is absent because none owns a finding.

---

## CLI wiring (`analyze.py`) — interim only

After `findings = detect(...)`, add `correlations = correlate(findings,
all_events)` and print a **terse, explicitly-interim** block (one line per
correlation: `[sev] actor  cross/breach  N findings  start–end  phase-chain`,
where the phase-chain skips unlabeled context steps). Drop the `TODO(P3)`
comment, keep `TODO(P4 — report)`. The grouped, prose, severity-sorted report
stays P4. Reuse the existing print idiom from `analyze.py:62-69`.

---

## Tests — `tests/test_correlator.py` (table-driven, real findings + real logs)

Module-scoped fixtures mirror `test_detector.py:30-49`: `events` (both real
files) → `rules` → `findings = detect(...)` → `correlations = correlate(findings,
events)`; helper `corr_for(correlations, actor)`.

**The three the user named, first-class:**
1. `test_d1_cross_file_breach` — `corr_for("10.0.0.50")`: `cross_source` and
   `confirmed_breach` both True; `sources == ("auth.log","webserver.log")`;
   timeline holds an `http_request` from webserver.log **and** an
   `ssh_auth_success` from auth.log; `brute_force_login` ∈ findings; labeled
   phases ⊇ {attempt, success} and the conn-close step has `phase is None`.
2. `test_d2_cross_file_recon_not_breach` — `corr_for("203.0.113.5")`:
   `cross_source` True, `confirmed_breach` **False**; the 3 invalid-user
   `ssh_auth_failure` events (auth.log) and the `path_traversal` web event are in
   the timeline; finding rule-set `== {path_traversal, repeated_forbidden_access}`;
   phases ⊇ {recon, attempt}.
3. `test_single_source_intact` — parametrized over `10.0.0.88`, `172.16.0.20`,
   `johndoe`: correlation exists, `cross_source` False, one source file, all of
   that actor's findings present, timeline non-empty. (10.0.0.88: both sqli
   findings, `len(timeline)==2`.)

**Supporting / negative / unit:**
4. `test_correlated_actor_set` — `{c.actor} == {10.0.0.50, 203.0.113.5, 10.0.0.88,
   172.16.0.20, johndoe}`; `len == 5`.
5. `test_benign_actors_not_correlated` — `corr_for` is `None` for `deploy`,
   `192.168.1.100`, `10.0.0.99`, `192.168.1.10`.
6. `test_confirmed_breach_only_d1` — `{c.actor for c in correlations if
   c.confirmed_breach} == {"10.0.0.50"}`.
7. `test_ssh_context_pulled_in` — 10.0.0.50 timeline contains 6 auth.log events
   (4 fail + 1 success + 1 closed) that are **not** findings → proves raw ssh
   events enter via `correlate`. (The closed event is present but `phase is None`.)
8. `test_timeline_chronological` — every timeline's timestamps non-decreasing.
9. `test_mixed_timeline_sorts` — **regression lock for the tz contract**: build a
   correlation whose timeline mixes web (`webserver.log`) and auth (`auth.log`)
   events (10.0.0.50) and assert it was produced without raising and is
   time-sorted. Fails loud if a future parser edit makes one side tz-naive.
10. `test_severity_is_max` — 172.16.0.20 medium, the rest high.
11. `test_phase_of_unit` — crafted `_ev` (reuse the `test_detector.py:64` helper
    pattern): ssh_success→success; ssh_fail invalid→recon, valid→attempt;
    sudo→lateral; **ssh_connection_closed→None**; brute_force 401→attempt /
    200→success; sqli→attempt; recon evidence→recon.
12. `test_no_findings_no_correlations` — `correlate([], events) == []`.

---

## Definition of Done (P3)

- [ ] `correlator.py`: `Step`, `Correlation`, `correlate`, `phase_of` — pure,
      deterministic (no clock/network/random; windows already in the events).
- [ ] D1 cross-file link ☑ · D2 cross-file link ☑ · single-source actors intact ☑
      · attack story phase-labeled & chronological ☑ · `confirmed_breach` D1-vs-D2 ☑
      · tz-comparability verified + regression-locked ☑.
- [ ] `analyze.py` interim correlation dump wired (marked interim).
- [ ] `pytest -q` green: new `test_correlator.py` + existing 40 pass, 9 E2E still
      skipped (P4 gate).
- [ ] Self-Validation Protocol stated in the build session; CLAUDE.md Current
      Status + Session Log + PROGRESS.md P3 boxes updated.
- [ ] Commits: `feat(correlate): …`, `test(correlate): …`, `feat(cli): …`,
      `docs(p3): …`.

## Out of scope (defer to P4)

Prose narration of the story, grouping/sorting for *display*, the visible "why
NOT flagged" dismissal section (F2 deploy / F1 O'Brien), JSON output. P3 returns
the **structure**; P4 renders it.

## Verification

```
.venv/bin/python -m pytest -q                       # new + existing green
.venv/bin/python analyze.py sample-logs/webserver.log sample-logs/auth.log
#   → 7 findings (unchanged) + 5 interim correlations:
#     10.0.0.50 cross/breach high · 203.0.113.5 cross high · 10.0.0.88 high
#     · johndoe high · 172.16.0.20 medium ; silent on every benign actor
```
