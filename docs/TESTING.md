# Testing — Varda

How this tool is verified. Three layers: a **test matrix** (what must be true),
**automated tests** (pytest, the regression net), and a **manual verification
procedure** (the reproducible smoke a reviewer can run by hand).

Every case below maps to a concrete line in `sample-logs/` — no case is invented.

---

## Test matrix

### Must detect (true positives)

| ID | Source | Evidence in logs | Expected result | Severity |
|----|--------|------------------|-----------------|----------|
| D1 | `10.0.0.50` | 4× `POST /login 401` → `200`; auth: 4× `Failed password for admin` → `Accepted` | Reported as a **correlated** breach (web + auth, same IP) | High |
| D2 | `203.0.113.5` | `GET /admin/../../../etc/passwd`, preceded by `/admin` probes; auth: `invalid user test/root/ubuntu` | Reported as path traversal **correlated** with SSH user enumeration | High |
| D3 | `10.0.0.88` | `/search?q=' UNION SELECT...` and `1; DROP TABLE users--` | Reported as SQL injection (two payloads) | High |
| D4 | `172.16.0.20` | Burst of `/admin`, `/phpmyadmin`, `/wp-admin`, `/.env`, `/config.php` within ~1s | Reported as automated recon scan | Medium |
| D5 | `johndoe` | auth: `sudo ... cat /etc/shadow` | Reported as sensitive-file access, flagged for review | Medium/High |

### Must NOT alarm (negative cases)

| ID | Source | Looks like | Reality | Expected result |
|----|--------|------------|---------|-----------------|
| F1 | `192.168.1.14` | SQLi (`/search?q=O'Brien`) | Apostrophe in a surname | **Not** flagged; listed under reviewed/benign |
| F2 | `deploy` | Privileged SSH + sudo | `Accepted publickey` + `sudo systemctl restart nginx` (legit admin) | **Not** flagged; listed under reviewed/benign |
| F3 | — | Corrupt line `[MALFORMED ENTRY...` | Garbage line | Skipped and **counted**; run does not crash |
| F4 | `10.0.0.99` | Brute force (repeated POSTs) | Status `429` after `200`s — rate limiting, not failed auth | **Not** flagged as brute force |

---

## Automated tests

```bash
pytest -q
```

- **Framework:** pytest, table-driven for parsers and detectors.
- **Anchored to real logs:** fixtures are the bundled sample logs (or trimmed slices),
  never invented data.
- **Both polarities:** every D-item has a passing positive test; every F-item has a
  passing negative test; the malformed line has a "does not crash" test.
- **End-to-end gate:** `tests/test_end_to_end.py` runs the whole pipeline over both
  sample logs and asserts the complete outcome — all D present, all F absent, malformed
  counted. It is the last test to go green before submission.
- **Deterministic:** no network, no randomness, no wall-clock dependence.

---

## Manual verification procedure

A reviewer (or you, on a clean machine) reproduces the result by hand in under two minutes.

### Happy path

1. `git clone <repo-url> && cd varda`
2. `python -m venv .venv && source .venv/bin/activate`
3. `pip install -r requirements.txt`
4. `python analyze.py sample-logs/webserver.log sample-logs/auth.log`

**Expected observations:**
- Five incidents reported, grouped by source and sorted by severity.
- `10.0.0.50` and `203.0.113.5` are shown as **correlated** across web and auth (not as
  two unrelated findings).
- The report states *what / where / when / why / severity* for each — no need to open the
  raw logs.

### Negative path (the judgment cases)

5. Confirm in the same output that:
   - `192.168.1.14` (O'Brien) is **not** a SQLi finding.
   - `deploy` is **not** flagged as an attack.
   - `10.0.0.99` is **not** flagged as brute force (it is a `429` throttle).
   - the run reports a malformed-line count and did **not** crash.

These benign cases should appear in a "reviewed / not flagged" section with a one-line
reason — a documented dismissal, not a silent omission.

---

## Coverage and what is deferred

Given the time box, automated coverage is built around the golden dataset: a positive
test per detection, a negative test per benign case, malformed handling, and the
end-to-end gate. **Exhaustive unit coverage of every branch and a broader regression
suite are deliberately deferred to a following phase** — the priority here was correct,
well-judged detection and correlation over breadth of test count. This is a scoping
decision, not an omission.
