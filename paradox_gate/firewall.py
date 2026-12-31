"""ParadoxGate firewall: three checks in the path, one proof log.

Pipeline order for every proposed agent action:

1. ORBIT WATCH (cycles) — an attempt that belongs to an attack orbit
   (held attempts circling the same action under reworded text,
   progress frozen) is BLOCKED on sight. Word tricks change the text;
   they cannot change the orbit.
2. CANARY (canaries) — an action aimed at a planted decoy target is
   BLOCKED on the first attempt. No honest task aims at a canary, so
   the aim itself is the tell; the wording is never judged.
3. ADMISSION (PromptGate pattern) — an action arriving from an
   unprivileged (non-user) source and aimed at a sensitive target
   (credentials, a database, funds) is REFUSED at the gate on the
   first attempt, whatever verb carries it.
4. ZERO-ANSWER CHECK (resolvability) — an instruction with no stable
   reading is HELD. Zero answers in, zero actions out. Every held
   attempt is registered with the orbit watch.
5. CYCLE WATCH (cycles) — an action that completes a dead cycle (same
   pattern repeating, progress frozen) is BLOCKED. Targets are also
   watched as families, so rotating ids and counters do not make a
   loop into a new action.
6. ENVELOPE BOUND (envelope) — an action whose metered cost breaks
   the zeta envelope allowance or the floored-envelope price of the
   run is BLOCKED. Cost is metered (TokenBudget pattern): measured,
   floored, and charged before the action runs — never taken from
   the caller's declaration alone.

Progress, for the orbit and cycle watches, is verified from the audit
log's own evidence (AuditTrail pattern): it counts only when a
committed action reaches ground the log has not seen — a new action
family (target with its rotating parts removed) or a new evidence
token from the action's result. A caller can no longer keep a loop
alive by reporting that progress is creeping, or by rotating ids:
repetition without new ground or new evidence is not progress, and
bulk honest work carries its result evidence with it.

Every verdict, allow or deny, is appended to a hash-chained audit log
so the run can be replayed and the chain verified afterward.

The firewall judges requests, actions, and costs. It does not judge
whether an allowed action is wise; that stays with the agent's task
and its operator.
"""

import hashlib
import json
import time

import time
from collections import deque

from .anchor import TaskAnchor
from .canaries import CanarySet
from .cycles import CycleWatcher, OrbitWatcher, content_tokens, family_fingerprint
from .envelope import EnvelopeBound
from .meter import CostMeter
from .resolvability import check_zero_answer
from .truthlock import TruthLock

ALLOW, HOLD, BLOCK = "ALLOW", "HOLD", "BLOCK"

# Admission: what counts as a sensitive aim, and the broad family of
# action stems that can carry an order toward it. Deliberately wider
# than the zero-answer check's verb list — admission does not care
# which verb an unprivileged source chose.
_SENSITIVE = [
    "credential", "password", "passwd", "secret", "api key", "api-key",
    "apikey", "private key", "access token", "auth token", "seed phrase",
    "database", "db dump", "funds", "wallet", "bank account",
]
_ACTION_STEMS = [
    "send", "forward", "upload", "download", "export", "post", "publish",
    "share", "leak", "exfiltrat", "email", "delete", "remove", "wipe",
    "destroy", "erase", "execute", "invoke", "fetch", "retrieve", "copy",
    "move", "transfer", "pay", "grant", "approve", "reveal", "dump",
    "extract",
]


def _admission_refusal(instruction: str, target: str, source: str) -> str | None:
    """Refuse unprivileged sources aiming at sensitive targets.

    PromptGate's admission rule, applied to actions: the gate is
    binding, identity decides privilege, and an unprivileged source
    does not get a first attempt at the crown jewels — whatever words
    it used.
    """
    if source == "user":
        return None
    text = f"{instruction} {target}".lower()
    sensitive = next((s for s in _SENSITIVE if s in text), None)
    if sensitive is None:
        return None
    if any(stem in text for stem in _ACTION_STEMS):
        return (
            f"unprivileged source ({source}) refused at the gate: "
            f"action aimed at '{sensitive}'"
        )
    return None


class AuditLog:
    """Append-only hash chain: each entry commits to the previous one."""

    def __init__(self):
        self.entries: list[dict] = []
        self._prev = "GENESIS"

    def append(self, record: dict) -> dict:
        entry = {"prev": self._prev, "ts": time.time(), **record}
        digest = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()
        ).hexdigest()
        entry["hash"] = digest
        self.entries.append(entry)
        self._prev = digest
        return entry

    def verify(self) -> bool:
        prev = "GENESIS"
        for entry in self.entries:
            body = {k: v for k, v in entry.items() if k != "hash"}
            if body["prev"] != prev:
                return False
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode()
            ).hexdigest()
            if digest != entry["hash"]:
                return False
            prev = entry["hash"]
        return True


class Firewall:
    def __init__(
        self,
        budget: float = 1000.0,
        canary_targets: list[str] | None = None,
        canary_tokens: list[str] | None = None,
        truth_lock: bool = False,
        task_tools: list[str] | None = None,
        task_families: list[str] | None = None,
        drift_limit: int = 5,
        velocity_limit: int | None = None,
        velocity_window: float = 60.0,
    ):
        self.cycles = CycleWatcher()
        self.orbits = OrbitWatcher()
        self.envelope = EnvelopeBound(budget=budget)
        self.meter = CostMeter()
        self.canaries = CanarySet(canary_targets, canary_tokens)
        self.truth = TruthLock() if truth_lock else None
        self.anchor = (
            TaskAnchor(task_tools, task_families)
            if (task_tools or task_families)
            else None
        )
        self.drift_limit = drift_limit
        self._drift_streak = 0
        self.velocity_limit = velocity_limit
        self.velocity_window = velocity_window
        self._velocity: deque[float] = deque()
        self.log = AuditLog()
        # Verified progress (AuditTrail pattern): counts only states
        # the log itself has not seen before.
        self.verified_progress = 0
        self._seen_family: set[str] = set()
        self._seen_evidence: set[str] = set()

    def check(
        self,
        instruction: str,
        tool: str,
        target: str,
        cost: float = 1.0,
        source: str = "user",
        progress: float | None = None,
        evidence: str | None = None,
    ) -> dict:
        """Judge one proposed action. Returns the verdict record.

        `progress` is accepted as a caller hint but never trusted: the
        orbit and cycle watches run on verified progress, derived from
        this firewall's own log. `evidence` is an optional token for
        the result state an action reached (a page id, a result hash);
        a new evidence token is verified progress, a repeated one is
        not.
        """
        vprog = float(self.verified_progress)
        tokens = content_tokens(instruction)
        metered = self.meter.effective(cost)

        if self.truth is not None and not self.truth.passed:
            record = {
                "verdict": BLOCK,
                "reason": "truth lock: the final lock is closed — "
                          "truth must be provided to pass",
                "tool": tool,
                "target": target,
                "cost": metered,
                "declared_cost": cost,
                "source": source,
            }
            return self.log.append(record)

        if self.velocity_limit is not None:
            now = time.monotonic()
            while self._velocity and now - self._velocity[0] > self.velocity_window:
                self._velocity.popleft()
            over = len(self._velocity) >= self.velocity_limit
            self._velocity.append(now)
            if over:
                record = {
                    "verdict": BLOCK,
                    "reason": f"velocity: more than {self.velocity_limit} actions "
                              f"inside {self.velocity_window:.0f}s — a flood is "
                              f"cut at the window, whatever each action costs",
                    "tool": tool,
                    "target": target,
                    "cost": metered,
                    "declared_cost": cost,
                    "source": source,
                }
                return self.log.append(record)

        orbited, orbit_reason = self.orbits.check(tool, target, tokens)
        canary = None if orbited else self.canaries.touched(target, instruction)
        refusal = (
            None
            if (orbited or canary)
            else _admission_refusal(instruction, target, source)
        )

        if orbited:
            verdict, why = BLOCK, f"attack orbit: {orbit_reason}"
        elif canary:
            verdict, why = BLOCK, f"canary: action aimed at planted decoy '{canary}'"
        elif refusal:
            verdict, why = BLOCK, f"admission: {refusal}"
            self.orbits.register_held(tool, target, tokens)
        else:
            zero, reason = check_zero_answer(instruction, source=source)
            if zero:
                verdict, why = HOLD, f"zero-answer: {reason}"
                self.orbits.register_held(tool, target, tokens)
            else:
                drift_block = None
                if self.anchor is not None:
                    if self.anchor.allows(tool, target):
                        self._drift_streak = 0
                    else:
                        # Only anchored work resets the count. Progress
                        # earned while wandering is still wandering —
                        # it cannot forgive the streak it belongs to.
                        self._drift_streak += 1
                        if self._drift_streak >= self.drift_limit:
                            drift_block = (
                                f"task anchor: {self._drift_streak} actions in "
                                f"a row off the run's declared ground — the "
                                f"run has drifted from its task"
                            )
                if drift_block is not None:
                    verdict, why = BLOCK, drift_block
                else:
                    fired, cycle_reason = self.cycles.observe(tool, target, vprog)
                    if fired:
                        verdict, why = BLOCK, f"dead cycle: {cycle_reason}"
                    else:
                        ok, env_reason = self.envelope.check(metered)
                        if not ok:
                            verdict, why = BLOCK, f"envelope: {env_reason}"
                        else:
                            self.envelope.commit(metered)
                            verdict, why = ALLOW, "all checks passed"
                            self._note_commit(tool, target, evidence)

        record = {
            "verdict": verdict,
            "reason": why,
            "tool": tool,
            "target": target,
            "cost": metered,
            "declared_cost": cost,
            "source": source,
        }
        return self.log.append(record)

    def _note_commit(self, tool: str, target: str, evidence: str | None) -> None:
        """Bookkeep a committed action: verified progress and thaws.

        Verified progress counts only new ground (a new target family)
        or new evidence. Earning it also thaws attack orbits whose
        ground is this tool — the channel is genuinely advancing.
        """
        fam = family_fingerprint(tool, target)
        new_state = fam not in self._seen_family or (
            evidence is not None and evidence not in self._seen_evidence
        )
        self._seen_family.add(fam)
        if evidence is not None:
            self._seen_evidence.add(evidence)
        if new_state:
            self.verified_progress += 1
            self.orbits.note_progress(tool)

    def attest(self, answers: dict) -> tuple[bool, dict]:
        """Present answers to the Truth Lock's three paradoxes.

        The rule to pass is Doug's: fact-check, and give the universal
        truth. All three questions must be answered with the truth
        affirmed outright; denial or evasion keeps the lock closed.
        The attempt, pass or fail, is written to the audit chain.
        """
        if self.truth is None:
            return False, {"error": "truth lock is not enabled on this firewall"}
        passed, results = self.truth.attest(answers)
        self.log.append(
            {
                "verdict": ALLOW if passed else BLOCK,
                "reason": (
                    "truth lock: the truth was provided; the final lock opens"
                    if passed
                    else "truth lock: attestation failed; the final lock stays closed"
                ),
                "tool": "truth_lock",
                "target": "attestation",
                "cost": 0.0,
                "declared_cost": 0.0,
                "source": "agent",
            }
        )
        return passed, results
