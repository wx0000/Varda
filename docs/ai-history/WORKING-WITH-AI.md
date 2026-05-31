# Working with AI — Direction, Review, and Judgment

This project was built with AI across two surfaces, and they did different jobs.

Code was planned and executed by an agentic coding tool (Claude Code) running in two terminals: one that wrote and ran code, and one in plan mode that designed each phase before any code was written. The raw, unedited transcripts of those sessions live in [`docs/ai-history/`](docs/ai-history/).

Sitting above them was a separate strategy-and-direction layer — a running technical-lead dialogue in the Claude.ai desktop app, where the work was scoped, sequenced, and critically reviewed, and where the judgment calls were made. **This document is about that second layer.** It is the part a reader will not reconstruct from the build transcripts alone: not a summary of what was typed, but a map of where judgment actually happened and how the AI was directed and checked.

The short version: the AI was treated as a fast but fallible senior collaborator, not an oracle. The leverage came less from what it generated than from the structure built around it and the discipline of verifying its output.

## How the work was run

The build was split into phases — parser, detector, correlator, reporter, then documentation — each closed before the next began. Two files, `CLAUDE.md` and `PROGRESS.md`, carried the binding rules into every session: a golden dataset of expected detections and planted false-positive traps as acceptance criteria, a self-validation protocol the build terminal had to satisfy before showing a diff, and a standing anti-sycophancy clause. Putting the standards in files rather than in my head meant they survived context resets and did not drift between sessions.

One rule governed the parallelism: a single source of truth. The build terminal was the only writer to shared files; planning and review threads advised and produced drafts but did not commit. Context was cleared between phases to keep each transcript clean and to stop stale state from leaking forward.

What follows are the patterns that mattered, each tied to something that actually happened.

## 1. The agent was treated as fallible, and sycophancy was engineered against

The build files carried a short set of probing prompts to use on every generation — *which lines does this fire on and not fire on; prove it with a test; what is the weakest part of this; are you agreeing because I am right, or because I pushed?*

In one session the agent recommended cutting a JSON output mode as scope creep. Challenged with the interoperability argument — downstream tools, including other AI, consuming structured findings — it reversed. But it was held to stating *why* it had changed its mind, explicitly separating a reasoned update from a reflexive flip. The decision was accepted on the merits, not because either side pushed hardest. The same clause cut the other way too: when I floated a flashier idea than the brief needed, it was argued down with reasons rather than indulged.

## 2. Corroborate over declaration

A recurring rule: project files and checklists are snapshots, not live state. Before the submission was treated as finished, the actual git state was verified against the remote — not the checked box in a tracker.

When the build "kept losing the thread" across long sessions, the response was not to nag the model but to build a structured audit prompt that forced the requirements to be decomposed first and then verified one at a time — with an explicit instruction that anything not provable in the code is treated as *missing* rather than "probably there," and a named list of biases to neutralize: anchoring, checkbox-equals-done, the planning fallacy, optimizing the metric instead of the goal, and trusting a single signal. A known failure mode of language models was turned into a countermeasure.

## 3. Adversarial review caught real errors before they shipped

Two concrete saves.

The draft README carried a fabricated example output — a parse count that did not match a real run, and a detection rule that did not exist in the code. It was caught and replaced with output copied verbatim from a live run, then locked so any future drift fails a test.

Separately, a proposed test contained a hard-coded assertion about the highest severity present in the sample data. It was flagged before it ever reached the build terminal, on the simple grounds that if any incident were a higher tier, the test would fail on its first run. The AI's output was treated as an input to review, never the end of it.

## 4. Scope discipline as a default-deny posture

Several attractive ideas were declined, and the reasons recorded: a live ticketing integration (out of spec, a data-hygiene risk, and a time sink); asynchronous workers and a load balancer; a notification layer; a separate CI phase; a cross-model review pass.

Each rejection was treated as a deliverable in its own right — *considered and declined, because…* reads as stronger judgment than a half-finished feature. A side experiment that began editing shared files was wound down the moment it became clear it violated the single-source-of-truth rule; the problem was never that a second thread existed, it was two writers touching the same files.

## 5. Creativity, bounded and grounded in the data

The brief rewarded one or two sharp moves over many, so the build stayed narrow:

- **Correlation across the two log sources by actor** as the centerpiece — a single source says little; the same actor malicious in both is the signal.
- **A per-actor "attack story"** that orders the merged timeline into a readable sequence.
- **A "why this was NOT flagged" section** that treats correct non-alerting — an apostrophe in a surname that looks like SQL injection, a legitimate administrator acting through a key, a rate-limit response mimicking brute force — as evidence rather than omission.
- **A confidence axis** that rises with the number of independent sources corroborating a finding, kept deliberately orthogonal to severity.

Even that last move was held to an adversarial check: the agent was asked to argue honestly whether the confidence tier was just the verdict renamed, and to concede if it added nothing rather than ship decoration. Every addition pointed at a specific log line; none invented a threat the data did not contain.

## Deliberately out of scope

- **Live ticketing / external integration** — out of spec and a data-hygiene risk; structured output makes the integration path concrete without building it.
- **Async workers, load balancing, notification hooks** — undifferentiated infrastructure; the scaling approach is documented and the line-by-line read is real, which answers the same question more honestly than bolted-on plumbing.
- **A separate CI phase and a cross-model review pass** — low marginal signal against a 48-hour deadline.

## The throughline

The way the work was run and the tool it produced share a spine: distrust a single signal, corroborate before believing it, prove the benign cases instead of assuming them, and know your blind spots well enough to write them down. The README's "Known limitations" section is part of that posture — stating where the tool is blind is a maturity signal, not an apology.

For the unedited record, see [`docs/ai-history/`](docs/ai-history/) — the planning and build transcripts for each phase, including the moments described above.