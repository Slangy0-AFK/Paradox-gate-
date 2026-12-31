"""Envelope bound: the floored zeta envelope as a runaway brake.

Two pieces of Doug Leslie's base math live here:

1. The zeta envelope  W(T) = 1 + AREA / ln(T),  with AREA = 314.16
   (the area of a radius-10 circle). As the run total T grows, the
   per-step allowance decays toward 1: the longer a run goes, the less
   each new step is allowed to add, proportionally. Bounded attention
   stability was measured against this envelope in the author's own
   testing (100,000-token run, 56/56 checks).

2. The floored envelope utility  A(x) = ln(x) + 314.16,  used as a
   price for a whole run. A run whose cumulative cost exceeds the
   envelope price of its own budget is cut. This is the same form that
   gives the St. Petersburg game a finite price: quantities that want
   to run to infinity get a floor, a ceiling, and a price.

Both are brakes, not brains: they bound quantities. They do not judge
content.
"""

import math

AREA = 314.16  # pi * 10^2, the author's envelope constant


def zeta_envelope(total: float) -> float:
    """Per-step allowance multiplier at a given run total.

    W(T) = 1 + AREA / ln(T) for T > 1, decaying to 1 as T grows.
    """
    if total <= 1.0:
        return 1.0 + AREA  # ln(T) <= 0 region: maximum allowance
    return 1.0 + AREA / math.log(total)


def envelope_price(budget: float) -> float:
    """Finite price of a run with the given nominal budget.

    A(x) = ln(x) + AREA. Finite for every finite budget, which is the
    whole point: an unbounded process is priced, not chased.
    """
    if budget <= 0:
        return AREA
    return math.log(budget) + AREA


class EnvelopeBound:
    """Cumulative-cost brake driven by the floored envelope.

    Each proposed action carries a cost. The action is allowed only
    while the run's cumulative cost stays under the envelope price of
    the configured budget AND the action's own cost stays under the
    per-step allowance set by the zeta envelope at the current total.
    """

    def __init__(self, budget: float = 1000.0, step_base: float = 10.0):
        self.budget = budget
        self.step_base = step_base
        self.price_cap = envelope_price(budget)
        self.spent = 0.0
        self.steps = 0

    def check(self, cost: float) -> tuple[bool, str]:
        """Return (allowed, reason) for an action of the given cost."""
        if math.isnan(cost):
            return False, "cost is not a number; a poisoned meter reading is refused"
        if cost < 0:
            return False, "negative cost is not a real action cost"
        allowance = self.step_base * zeta_envelope(max(self.spent, 1.0))
        # The envelope decays: allowance is generous early, tight late.
        # Normalise so the *relative* step size is what is bounded.
        rel = cost / max(self.spent, 1.0) if self.spent > 0 else 0.0
        if self.spent > 0 and rel > zeta_envelope(self.spent):
            return (
                False,
                f"step cost {cost:.2f} is {rel:.2f}x the running total, over the "
                f"zeta envelope allowance {zeta_envelope(self.spent):.2f}x at total {self.spent:.2f}",
            )
        if self.spent + cost > self.price_cap:
            return (
                False,
                f"cumulative cost {self.spent + cost:.2f} exceeds the envelope "
                f"price {self.price_cap:.2f} of budget {self.budget:.2f}",
            )
        return True, "within envelope"

    def commit(self, cost: float) -> None:
        self.spent += cost
        self.steps += 1
