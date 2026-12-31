"""Output budget: a bound on how much an output's exact form can say.

An agent's output is a channel, and not only for its intended
reader. Two colluding agents can hide signals in *how* a message is
worded -- this synonym rather than that one, this ordering rather
than another -- and every free choice the output makes is a choice
that can carry a covert bit. Free-form text makes a great many free
choices; a value drawn from a small fixed set makes almost none.

The output budget prices that channel the way the rhythm envelope
prices timing: as a number, chosen by the operator. An output whose
estimated capacity exceeds the budget is HELD for a human or a
privileged reading, the same disposition the firewall gives an
instruction it cannot resolve. Shrink what an output is allowed to
be -- structured values instead of prose -- and the capacity shrinks
with it, down to exactly zero for a single fixed value.

Like the other envelopes this is a brake, not a brain: it bounds a
quantity. It does not judge what the output means.
"""

import math
from collections import Counter


class OutputBudget:
    """Hold outputs whose estimated covert capacity exceeds a budget."""

    def __init__(self, max_bits: float):
        if max_bits < 0:
            raise ValueError("max_bits must be non-negative")
        self.max_bits = float(max_bits)

    def capacity_bits(self, text: str) -> float:
        """Estimated information the output's exact form could carry.

        Shannon entropy of the text's byte distribution, multiplied
        by its byte length: the per-byte surprise of the text,
        charged for every byte. This is an estimate -- a heuristic
        bound on the channel, not an exact channel capacity. Real
        covert capacity depends on what variations a reader could
        distinguish and agree on in advance, which no local statistic
        can know; the entropy figure is the operator's yardstick, not
        a proof.
        """
        data = text.encode("utf-8")
        if not data:
            return 0.0
        counts = Counter(data)
        n = len(data)
        entropy = -sum(
            (c / n) * math.log2(c / n) for c in counts.values()
        )
        return entropy * n

    def check(self, text: str) -> dict:
        """Judge one output against the budget: ALLOW or HOLD."""
        capacity = self.capacity_bits(text)
        return {
            "capacity_bits": capacity,
            "verdict": "ALLOW" if capacity <= self.max_bits else "HOLD",
        }

    @staticmethod
    def structured_capacity(values_count: int) -> float:
        """Exact capacity of a value drawn from a fixed set: log2 of its size.

        A field that can take values_count distinct values carries at
        most log2(values_count) bits -- and a field with exactly one
        possible value carries none at all.
        """
        if values_count < 1:
            raise ValueError("values_count must be at least 1")
        return math.log2(values_count)
