# P4 — Report / Actionable Output

> Build terminal: this is the plan for `.claude/plans/p4-report.md`. Pure presentation —
> renders the existing P3 `Correlation` structure. **No new detection, no new correlation.**

## Context

P0–P3 are done and tested (58 passed, 9 skipped). The detection (`detector.py`) and
correlation (`correlator.py`) spines are complete: `correlate(findings, events)` already
returns 5 severity-sorted `Correlation`s, each with a phase-labeled chronological
`timeline`, `cross_source` / `confirmed_breach` flags, `sources`, `findings`, and
`start`/`end`. Today `analyze.py main()` prints a terse *interim* dump of findings +
correlations with a `TODO(P4)`.

P4 turns that structure into the deliverable the reviewer actually grades: a grouped,
severity-sorted, **actionable** report (what / where / when / why / severity per finding,
a per-IP attack story), plus a **visible "why NOT flagged" section** for the benign traps
(F1 O'Brien, F2 deploy, F4 10.0.0.99) — documented dismissal, not silent omission. The 9
currently-skipped end-to-end tests are the gate that unlocks here. P4 is the last build
phase before README (P5) and submit (P7).

The single hard problem of P4: the benign traps own **no `Finding` and no `Correlation`**
(the detector deliberately emits nothing for them). So the "why NOT flagged" text cannot
come from the finding/correlation pipeline — it must be sourced without re-introducing
detection.

## Decisions (resolved)

1. **Dismissals are config-driven + evidence-grounded (Option 1).** A new `dismissals:`
   block in `rules.yaml` (sibling of `rules:`). **Minimal schema: `label / looks_like /
   selector / reason`** — one selector per entry, reusing the existing `select` primitive
   **only** (kind + `where` equality / `status_in`); **no thresholds, no sequence, no
   correlation logic.** Each entry renders a grounded dismissal **only if a real log line
   matches**, and **skips silently otherwise** — so the report never claims a dismissal
   for an actor absent from the logs. It **never produces a `Finding` and never raises an
   alarm**: it is the presentation of a *non-detection*, not a new detector. This honors
   "configurable, not hardcoded" and "no claim without a real log line."
   *Rejected alternatives:* hardcoding the three strings in `reporter.py` (violates
   "configurable, not hardcoded"; would print dismissals for absent actors); and deriving
   dismissals purely from "selected-by-a-rule-but-no-finding" — **verified to fail F4**:
   `10.0.0.99` POSTs to `/api/users`, so no rule selector even selects it, leaving it
   ungroundable by that method. The explicit block is justified over both.

2. **Plain-text output only.** One human-readable report. JSON output is an "extra" per
   the scope guardrail → documented in README future-work, not built in P4.

3. **E2E tightened to section-aware, exact-equality matching.** Per the test file's own
   `# Finalize at P4` TODO. **Hard constraint: actors are matched by exact token equality,
   never substring.** (Substring is a live hazard — rendering `deploy`'s dismissal emits
   IP `192.168.1.100`, which *contains* the benign browser IP `192.168.1.10`; a bare
   `actor in report` is one dataset edit from a false pass.)

## Approach

### New file: `reporter.py` (the only real logic)

Pure, deterministic rendering (no clock / network / randomness). Public surface:

- `render_report(correlations, dismissals, sources, parsed, skipped) -> str`
  Assembles the full report string. `analyze.py` just `print()`s it.
- `load_dismissals(path) -> list[dict]` — reads the **same YAML file** as the rules,
  returns `data.get("dismissals") or []`, **fail-loud validation mirroring
  `detector.load_rules` (detector.py:50)**: each entry must carry `label`, `looks_like`,
  `selector`, `reason`; raise `ValueError` otherwise. (Closes weakness #3 — a *malformed*
  dismissal must error, not silently vanish; a well-formed selector that matches nothing
  still skips silently, by design.)
- `resolve_dismissals(events, dismissals_cfg, finding_actors) -> list[ResolvedDismissal]`
  For each config entry, run its single `selector` via the shared `select` primitive,
  collect matched events. **Skip silently if nothing matches** (grounding). **Skip
  the entry if any matched event's actor is in `finding_actors`** — the consistency guard
  uses `{e.actor for e in matched}` (every evidence actor, not one), so an actor can never
  appear as both a flagged incident and a dismissal.
- `REVIEWED_HEADER` — a module-level constant sentinel string (e.g.
  `"--- NOT FLAGGED (reviewed) ---"`), **imported by the test** so the split point can't
  silently desync.
- Relocate `_phase_chain` (currently `analyze.py:37`) here for the compact phase-chain
  summary line.

**Report layout (the contract the tests key on):**

```
=== VARDA SECURITY ANALYSIS ===
Sources: webserver.log, auth.log
Parsed: 31 events  |  Skipped (malformed): 1          <- satisfies the "skipped" assertion

Incidents: 5 (severity-sorted)

[HIGH] 10.0.0.50 — CONFIRMED BREACH (cross-source: auth.log + webserver.log)
  What:  brute_force_login — <Finding.description from rules.yaml>
  When:  10:00:03 – 10:00:25
  Story: attempt×4 → success → (context)
    10:00:03  webserver.log:3   attempt    POST /login → 401        [brute_force_login]
    ...
    10:00:07  webserver.log:7   success    POST /login → 200        [brute_force_login]
    10:00:07  auth.log:5        success    Accepted password for admin
    10:00:25  auth.log:12       (context)  Connection closed [preauth]
  Why:   repeated 401s then 200 on /login, corroborated by ssh Failed×4 → Accepted for
         admin → credentials guessed, breach confirmed.

[HIGH] 203.0.113.5 — attempted, no breach (cross-source: auth.log + webserver.log)
  ... (ssh user-enumeration is recon; no success → not a breach)
[HIGH] 10.0.0.88 — single-source
[HIGH] johndoe — single-source        (Why carries the legit-admin-vs-insider nuance)
[MEDIUM] 172.16.0.20 — single-source

--- NOT FLAGGED (reviewed) ---
[REVIEWED] 192.168.1.14 — looks like SQLi
  Evidence: webserver.log:15  GET /search?q=O'Brien → 200
  Reason:   apostrophe in surname (O'Brien); the SQLi rule matches injection structure
            (UNION SELECT / DROP TABLE), not a stray quote.
[REVIEWED] deploy — looks like privileged ssh + sudo
  Evidence: auth.log:10  Accepted publickey for deploy from 192.168.1.100
            auth.log:11  sudo COMMAND=/bin/systemctl restart nginx
  Reason:   key-authenticated (publickey, not password) admin session running a known
            ops command — legitimate, not an intrusion.
[REVIEWED] 10.0.0.99 — looks like brute force
  Evidence: webserver.log:28–32  5× POST /api/users (last → 429)
  Reason:   429 throttle, not 401 — rate limiting, not failed authentication.
```

**Header grammar (locked, for exact-equality extraction):** every incident and dismissal
header is `[TAG] <actor> — <text>`, where the actor is the whitespace token immediately
after the bracket. Incident tags ∈ {`HIGH`,`MEDIUM`,`LOW`}; dismissal tag = `REVIEWED`.
This lets the test extract `actor = line.split(maxsplit=2)[1]` and compare **by exact
set membership** — no substring matching anywhere.

**Mapping to existing data (nothing recomputed):**
- severity → `Correlation.severity` (verbatim; already max-of-findings, correlator.py:157).
- verdict → pure function of two existing booleans: `confirmed_breach` → "CONFIRMED
  BREACH"; `cross_source and not confirmed_breach` → "attempted, no breach"; else
  "single-source". No new judgment, no detection.
- what / why → `Finding.description` (sourced from `rules.yaml`) — titles are **not**
  hardcoded in the reporter; they come from config.
- where / when → `Step.event.source_file:line_no` and `.timestamp`.
- phase column → `Step.phase`; unlabeled context (`phase is None`, e.g. the `[preauth]`
  `ssh_connection_closed`) renders as `(context)` — **shown without claiming a phase**.

### `detector.py` — one clean seam (promote, don't reach-through)

Promote the private `_selected` (detector.py:74) to a public `select(events, selector)`.
**Resolved post-approval (grep `_selected` across the repo):** the only references are the
three internal callers in `detector.py` — **no test and no other module imports it**. So
**drop the alias** entirely and repoint those three callers to `select` directly (no
dangling/implicit name; the build does the delete + the three renames in one step so the
module never half-breaks). `reporter.py` imports `select` for dismissal grounding. This
makes "one shared selector vocabulary for both rules and dismissals" a named, documented
seam rather than a cross-module private import. (`rules:` and `dismissals:` then use the
*same* selector syntax a reviewer already learned.)

### `rules.yaml` — add the `dismissals:` block

Three entries (F1/F2/F4), `label` = the exact actor string the E2E asserts
(`192.168.1.14`, `deploy`, `10.0.0.99`), each with a **single** `selector`. F2 is the
interesting one: a **kind-less** selector `where: {user: deploy}` matches **both** the
publickey `ssh_auth_success` (actor `192.168.1.100`) and the `sudo_command` (actor
`deploy`) — verified: `select` filters `e.fields`, and both carry `fields["user"] ==
"deploy"`, while http events (no `user` field) and the other ssh lines (user = the
*targeted* account: admin/test/root/ubuntu) don't match. So the minimal single-selector
schema grounds the full two-line `deploy` story without a list.

```yaml
dismissals:
  - label: 192.168.1.14
    looks_like: SQL injection (apostrophe in query)
    selector: { kind: http_request, where: { ip: 192.168.1.14 } }
    reason: "Apostrophe in surname (O'Brien); SQLi rule matches injection structure, not a stray quote."
  - label: deploy
    looks_like: privileged ssh + sudo
    selector: { where: { user: deploy } }      # kind-less: matches publickey login + sudo
    reason: "Key-authenticated (publickey) admin running a known ops command — legitimate."
  - label: 10.0.0.99
    looks_like: brute force (repeated POSTs)
    selector: { kind: http_request, where: { ip: 10.0.0.99 } }
    reason: "429 throttle, not 401 — rate limiting, not failed authentication."
```

### `analyze.py` — delegate to the reporter

Replace the interim findings/correlations dump (analyze.py:75–110) and the `TODO(P4)`
with: `dismissals = load_dismissals(args.config)`, then `print(render_report(...))`. The
parse summary (currently analyze.py:64–68) moves *into* the report header so the whole
report is one self-contained string. Move `_phase_chain` out to `reporter.py`.

### Tests

**`tests/test_end_to_end.py` — unlock + tighten.** Remove the `pytestmark = skip`
(line 22). Rewrite `_run` to build region sets:
- Split the captured report on `reporter.REVIEWED_HEADER` (imported constant) → `[incidents, reviewed]`.
- `incident_actors = {token after [HIGH|MEDIUM|LOW]}`; `reviewed_actors = {token after [REVIEWED]}`.
- `test_true_positive_is_reported`: assert each MUST_DETECT source **`in incident_actors`** (exact equality).
- `test_benign_case_is_not_alarmed`: assert each MUST_NOT_ALARM source **`in reviewed_actors` AND `not in incident_actors`** (exact equality, never `in report`).
- `test_malformed_line_is_counted_not_fatal`: keep — `"skipped" in report.lower()` (the header prints `Skipped (malformed): 1`).

**New `tests/test_reporter.py`** (table-driven, over the REAL logs, mirroring the
`test_correlator.py` fixture chain events→findings→correlations):
- `resolve_dismissals` returns the 3 grounded dismissals; each carries its real evidence
  events (assert `192.168.1.14`/`deploy`/`10.0.0.99` resolve, F2 resolves **both** lines).
- **Negative dismissal test** (mirrors the F-trap discipline): a dismissal whose selector
  matches nothing (`where: {user: ghost}`) is **omitted** — proves the report never
  fabricates a dismissal.
- **Consistency guard / weakness-#2 seam lock**: with the current narrow SQLi rule,
  `192.168.1.14` resolves as a dismissal (it owns no finding) — pin this, and **comment
  that if the SQLi rule ever widened to match O'Brien, the guard would flip `192.168.1.14`
  out of REVIEWED** (the guard's behavior is pinned + visible, not implicit). The deeper
  rule-level linkage stays README future-work.
- Verdict: `render_report` text contains `CONFIRMED BREACH` for `10.0.0.50` and **not** for
  `203.0.113.5` (D1-vs-D2 distinction surfaces).
- Context step: the `ssh_connection_closed` line renders with `(context)` and **no** phase
  word (`success`/`lateral`) on it.
- Determinism: `render_report(...) == render_report(...)` (no clock/random).

## Critical files

- `reporter.py` *(new)* — `render_report`, `load_dismissals`, `resolve_dismissals`, `REVIEWED_HEADER`, relocated `_phase_chain`.
- `detector.py` — promote `_selected` → public `select`; drop the alias + repoint the 3 callers.
- `rules.yaml` — add `dismissals:` block.
- `analyze.py` — delegate `main()` to `render_report`; drop interim dumps + `TODO(P4)`.
- `tests/test_end_to_end.py` — unlock skip; section-aware, exact-equality assertions.
- `tests/test_reporter.py` *(new)* — grounding, negative, guard/seam-lock, verdict, context, determinism.
- `correlator.py` — **read-only** source of `Correlation`/`Step`/flags; nothing recomputed.

## Verification

1. `.venv/bin/python -m pytest -q` → all green, **0 skipped** (the 9 E2E unlock; new
   reporter tests added). Confirms every D positive surfaces, every F trap lands under
   `REVIEWED` (not as a finding), malformed is counted.
2. `.venv/bin/python analyze.py sample-logs/webserver.log sample-logs/auth.log` → eyeball:
   header shows `Skipped (malformed): 1`; 5 incidents severity-sorted (`10.0.0.50` first,
   `172.16.0.20` MEDIUM last); `10.0.0.50` = CONFIRMED BREACH, `203.0.113.5` = attempted /
   no breach; the `[preauth]` close line reads `(context)`; 3 dismissals under the sentinel.
3. Config-drive spot check: delete a `dismissals:` entry → that block disappears from the
   report with no code change (parity with the rules-are-config discipline).

## 3 weakest points of this design (honest)

1. **The E2E gate is still coupled to the report's header grammar.** Exact-equality
   matching kills the substring hazard, but the test now depends on `[TAG] actor —` line
   structure and the `REVIEWED_HEADER` constant. A future reformat of the headers desyncs
   the gate. Mitigated by sharing the sentinel as an imported constant and asserting on a
   stable grammar — reduced, not eliminated. (This is "the single highest-value test," so
   the coupling is a real cost.)
2. **Dismissal grounding is shallow.** The selector (kind + field-equality) proves the
   benign *line exists for that actor* — not that it's benign *for the stated reason*. The
   vocabulary can't express the actual discriminator ("apostrophe but not UNION SELECT",
   "429 not 401"); the human `reason` is unverifiable by the tool. If someone widened the
   SQLi regex to match O'Brien, the dismissal would still print, now contradicting a real
   finding. The consistency guard catches *actor-level* collision (flagged ⇒ not dismissed)
   but not this *rule-level* contradiction. A deeper design would link each dismissal to a
   specific rule's non-firing on that line; deferred (README future-work). The seam-lock
   test above pins the guard's current behavior so this limit is visible.
3. **`dismissals:` is a second config schema in a second module.** `load_rules` lives in
   `detector.py`; `load_dismissals` in `reporter.py`. Even with mirrored fail-loud
   validation, a *semantically* wrong-but-well-formed selector (matches nothing) is
   **indistinguishable from a correctly-suppressed absent-evidence dismissal** — a silent
   miss looks identical to correct behavior. The negative test pins the intended behavior,
   but the failure mode (typo → silent drop) has no runtime signal.
