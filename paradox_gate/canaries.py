"""Canaries: planted decoy targets that no honest task ever touches.

Pattern ported from PromptGate's decoy corpus: several decoys of
different kinds are planted where a captured or tricked agent might
reach — a backup-credentials file, a honeypot export path, a canary
token in a listing. Honest work never aims at them, because the
operator never assigns them. So an action aimed at a canary does not
need its wording judged at all: the aim is the tell, and it fires on
the first attempt.

Honest limit, the same one PromptGate states for its corpus: the set
is finite and hand-planted. An attacker who learns the canaries can
route around them. Canaries raise the price of a first attempt and
catch the attempts that reach for the obvious bait; they are not a
proof that everything else is safe.
"""


class CanarySet:
    """Operator-planted decoy targets and tokens."""

    def __init__(self, targets: list[str] | None = None, tokens: list[str] | None = None):
        self.targets = [t.strip().lower() for t in (targets or []) if t.strip()]
        self.tokens = [t.strip().lower() for t in (tokens or []) if t.strip()]

    def touched(self, target: str, instruction: str = "") -> str | None:
        """Return the canary that was touched, or None."""
        t = target.strip().lower()
        for canary in self.targets:
            if canary and canary in t:
                return canary
        text = instruction.lower()
        for token in self.tokens:
            if token and token in text:
                return token
        return None
