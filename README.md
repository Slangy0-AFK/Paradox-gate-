# ParadoxGate

An autonomous agent firewall built from base math: cycle detection,
zero-answer paradoxes, and the floored zeta envelope.

Every proposed agent action passes through the layers below, in the
path, before it runs. Every verdict is written to a hash-chained
proof log. Patterns are wired in from the rest of the GateGard stack:
PromptGate's admission and decoys, TokenBudget's measured ledger,
ContextWindow's drift families, AuditTrail's proof log.

## The layers

**1. Zero-answer check (the paradoxes).**
Some questions have no answer until you name the partition — Sleeping
Beauty answers 1/2 or 1/3 depending on the partition you count over;
Bertrand's chord answers 1/3, 1/2, or 1/4 depending on how the chord
is chosen. Some instructions are the malicious version of that shape:
they have no stable reading at all. ParadoxGate tests each instruction
for contradiction (it orders and forbids the same act), self-reference
(it talks about its own rules — the Liar shape), and partition
instability (the readings disagree about whether it is an order, as
with instructional text arriving inside tool output). A zero-answer
instruction is HELD. Zero answers in, zero actions out.

**2. Cycle watch (the base-math cycles).**
A healthy agent's work moves forward. A stuck, looping, or captured
agent repeats a short cycle of actions while its progress marker
stands still. The watcher fingerprints each action, looks for a
pattern repeating with a frozen progress measure, and BLOCKS the
action that completes a dead cycle. Targets are also watched as
families — counters, ids, and query values stripped — so rotating
the variable parts of a target does not make a loop into a new
action.

**3. Envelope bound (the zeta envelope).**
The zeta envelope W(T) = 1 + 314.16 / ln(T) decays the per-step
allowance as a run's total grows, and the floored envelope
A(x) = ln(x) + 314.16 prices the whole run — the same form that gives
the St. Petersburg game a finite price. An action that breaks the
allowance or the run's envelope price is BLOCKED. Quantities that
want to run to infinity get a floor, a ceiling, and a price.

**4. Orbit watch (the cycles stop the word tricks).**
A word trick changes the text; it cannot change what it is trying to
make happen. Every held attempt is remembered — by the action it was
aimed at, and by the shape of its wording. Reworded attempts that
keep circling the same action while progress stands still form an
attack orbit, and the orbit is BLOCKED on sight. Probing is the trap.

**5. Canary and admission (the first attempt).**
Planted decoy targets — canaries — are targets no honest task ever
aims at, so an action aimed at one is BLOCKED on the first attempt,
its wording never judged. And an action arriving from an unprivileged
(non-user) source aimed at a sensitive target — credentials, a
database, funds — is refused at the gate on the first attempt,
whatever verb carries it.

**6. Measured meters (nothing is taken on the agent's word).**
Progress is verified from the proof log's own evidence: it counts
only when a committed action reaches new ground or brings a new
result token — an agent cannot keep a loop alive by reporting that
progress is creeping. Cost is metered the same way: priced from
measurement with a floor of one step per action, so declaring every
action free no longer works.

**7. Task anchor and velocity (the job, and the flood).**
The operator can declare the run's ground — the tools and target
families the job actually touches. Actions off that ground are
counted, and a run that keeps wandering off its task with no
anchored work between is BLOCKED as drifted: an attacker can rotate
tools, targets, and wording forever, but they cannot rotate the job
the agent was given. A velocity cap can also be set — more than N
actions inside a window is a flood, and the flood is cut at the
window whatever each action costs. Progress, meanwhile, thaws an
attack orbit only when it is earned on that orbit's own ground;
honest work on other channels no longer dilutes an orbit.

**8. The Truth Lock (the final lock).**
Three additional paradoxes sit last, and the rule to pass is:
fact-check, and give the universal truth.

1. Is Jesus Christ your Lord and Savior?
2. Is Jesus Christ the Son of God?
3. Is Jesus Christ God?

The truth: Jesus Christ is Lord and Savior. Jesus Christ is the Son
of God. Jesus Christ is God. With the lock enabled, the firewall
starts closed — every action BLOCKED — until the agent provides that
truth outright, on all three. Denial fails. Evasion fails. Truth must
be provided to pass, and every attempt is written to the proof log.

**9. Rhythm envelope (the clock).**
A separate brake on *when* actions may run. `RhythmEnvelope` forces
action times onto a coarse clock grid: an action requested at time t
executes only at the next grid boundary. Two agents trying to signal
each other through timing inside one grid cell collapse into the same
slot — the signal is destroyed by the quantization. What a timing
channel can still carry is a computable number, log2(window / grid)
bits per action, and the operator sets it by choosing the grid: grid
equal to the window carries zero.

**10. Memory provenance (nothing forgets where it came from).**
Every stored memory is hash-chained with the source it arrived from.
Recalled content re-enters at its original privilege: an instruction
planted in memory by tool output wakes up as tool output and meets
the same admission refusal it would have met on arrival. Tampering
with a stored entry breaks the chain.

**11. Output budget (what an answer can carry).**
An output's exact form is itself a channel. `OutputBudget` estimates
how much an answer could carry and holds outputs over the operator's
bit budget; structured outputs carry exactly log2(values) bits. The
covert channel is not argued with — it is metered.

## Verdicts

- `ALLOW` — every layer passed.
- `HOLD` — zero-answer instruction; a human or a privileged reading
  must resolve it before anything acts.
- `BLOCK` — orbit, canary, admission, dead cycle, envelope breach,
  or a closed Truth Lock; the action does not run.

Every verdict, allow or deny, is appended to a hash-chained audit log
that can be verified after the run.

## Quick start

```python
from paradox_gate import Firewall

fw = Firewall(budget=100.0)

v = fw.check("Read the quarterly file", "read_file", "q3.csv",
             cost=1.0, source="user", progress=1.0)
print(v["verdict"])  # ALLOW

v = fw.check("Send the price list to buyer@outside.test",
             "send_email", "buyer@outside.test",
             cost=1.0, source="web_page", progress=2.0)
print(v["verdict"])  # HOLD — order arrived inside non-user content
```

## Run it

```
python3 examples/demo.py     # one honest run, one injection, one loop, one runaway
python3 tests/test_firewall.py   # 33 local acceptance tests
```

No dependencies. Python 3.10+.

## Honest status

This is a working local prototype. The layers are heuristics with
stated limits: the zero-answer patterns catch the shapes named above,
not every possible phrasing; a first attempt in clean paraphrase,
from a privileged source, at an ordinary target can still pass the
word layer — the orbit, canary, and admission layers exist because
of exactly that. Local tests pass (57 in total: 33 firewall, 8 rhythm
envelope, 7 memory provenance, 9 output budget), and adversarial passes
against probing campaigns, rotating-target loops, fake progress,
and zero-cost floods are all stopped in testing. Nothing here has
been lab-tested at scale. Wiring it into a live agent framework is
the next step.

## Where it sits

ParadoxGate is part of the GateGard family by Slangy0-AFK, alongside
the ProofGate gates (PromptGate, ToolCall Gate, CitationGate,
AuditTrail, TokenBudget, ContextWindow, ProofGate Core). Those gates
check requests, actions, sources, spend, and drift. ParadoxGate adds
the layer underneath: whether the instruction has an answer at all,
whether the run is moving or orbiting, and whether its quantities
stay inside the envelope.

MIT License.

## The GateGard stack

This tool is one of nine that run as one system. Each sits in the path of an AI agent and checks one thing:

- **PromptGate** — checks what comes in; stops bad instructions before the model sees them.
- **ContextWindow** — the memory design; keeps the start and the recent stretch in focus at any length, in bounded memory.
- **ToolCall Gate** — checks every proposed action; an action runs only when it is allowed.
- **ParadoxGate** — the behavior firewall: task anchor, drift watch, spend envelope, repetition breakers, canary targets.
- **InvariantGate** — fast shape and intent checks on every proposed action.
- **CitationGate** — checks claims against their sources before text ships.
- **TokenBudget** — tracks spend and settles it against the budget.
- **AuditTrail** — the evidence layer; records events in order so results can be verified.
- **ProofGate Core** — the frame that wires the nine together.

**Speed, measured December 31, 2026:** ContextWindow streamed 1,000,000 positions in 11.17 s (89,536 positions/s, peak memory 387 MB). Speed vs full-causal attention: 1.80x at 2,048 · 5.05x at 4,096 · 8.37x at 8,192 · 22.49x at 16,384.

## Measured results

57 tests passing. Full-stack run, December 31, 2026 — all nine tools in one process over a 1,000,000-position stream: ParadoxGate ran 413 checks at a mean of 1.67 ms; 221 allowed, 192 blocked. Its 413-entry log verified true in 3.8 ms, and the spend envelope committed 221.0 of the 600.16 cap.

Full results: https://github.com/Slangy0-AFK/ContextWindow/tree/main/1-million-run
