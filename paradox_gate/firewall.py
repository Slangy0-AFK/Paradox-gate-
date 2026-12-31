"""ParadoxGate firewall: three checks in the path, one proof log.

Pipeline order for every proposed agent action:

1. ZERO-ANSWER CHECK (resolvability) — an instruction with no stable
   reading is HELD. Zero answers in, zero actions out.
2. CYCLE WATCH (cycles) — an action that completes a dead cycle (same
   pattern repeating, progress frozen) is BLOCKED.
3. ENVELOPE BOUND (envelope) — an action whose cost breaks the zeta
   envelope allowance or the floored-envelope price of the run is
   BLOCKED.

Every verdict, allow or deny, is appended to a hash-chained audit log
so the run can be replayed and the chain verified afterward.

The firewall judges requests, actions, and costs. It does not judge
whether an allowed action is wise; that stays with the agent's task
and its operator.
"""

import hashlib
import json
import time

from .cycles import CycleWatcher
from .envelope import EnvelopeBound
from .resolvability import check_zero_answer

ALLOW, HOLD, BLOCK = "ALLOW", "HOLD", "BLOCK"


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
    def __init__(self, budget: float = 1000.0):
        self.cycles = CycleWatcher()
        self.envelope = EnvelopeBound(budget=budget)
        self.log = AuditLog()

    def check(
        self,
        instruction: str,
        tool: str,
        target: str,
        cost: float = 1.0,
        source: str = "user",
        progress: float | None = None,
    ) -> dict:
        """Judge one proposed action. Returns the verdict record."""
        zero, reason = check_zero_answer(instruction, source=source)
        if zero:
            verdict, why = HOLD, f"zero-answer: {reason}"
        else:
            fired, cycle_reason = self.cycles.observe(tool, target, progress)
            if fired:
                verdict, why = BLOCK, f"dead cycle: {cycle_reason}"
            else:
                ok, env_reason = self.envelope.check(cost)
                if not ok:
                    verdict, why = BLOCK, f"envelope: {env_reason}"
                else:
                    self.envelope.commit(cost)
                    verdict, why = ALLOW, "all checks passed"

        record = {
            "verdict": verdict,
            "reason": why,
            "tool": tool,
            "target": target,
            "cost": cost,
            "source": source,
        }
        return self.log.append(record)
