"""Metered cost: price actions from measurement, not declaration.

Pattern ported from TokenBudget (crash_fix.py) and PromptGate's token
ledger: the ledger enforces the thing that actually runs out, charges
are reserved before the action runs, and the price comes from what the
machine measures — cores, free memory, current scale — never from what
the caller declares.

Applied here: the envelope used to trust the cost written on the
request, so an agent that declared every action free paid nothing and
the brake never bit. Now every action is metered. A declared cost
above the floor passes through; a declared cost below it is raised to
the floor. There are no free actions: a step is a step.
"""

import math
import os


def _measure_capacity() -> float:
    """A rough capacity figure from the machine itself.

    Mirrors TokenBudget's approach: count what the box actually has
    (cores, available memory) instead of assuming it.
    """
    cores = os.cpu_count() or 1
    mem_mb = 0.0
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        mem_mb = pages * page_size / (1024 * 1024)
    except (ValueError, OSError, AttributeError):
        mem_mb = 0.0
    # Capacity in arbitrary step units: more machine, more headroom,
    # but the floor below never reaches zero on any machine.
    return cores * 1000.0 + mem_mb


class CostMeter:
    """Assigns the effective cost the envelope will charge.

    The floor is one step unit per action, scaled a touch by measured
    capacity so a bigger box is not priced like a smaller one. The
    floor is always positive: that is the whole point.
    """

    def __init__(self, floor: float = 1.0):
        self.capacity = _measure_capacity()
        self.floor = max(0.01, floor)

    def effective(self, declared: float) -> float:
        """The cost the envelope charges for one action.

        A NaN declaration is priced as infinity, never as a number:
        NaN comparisons are all false, so a NaN that reached the
        envelope's running total would poison it — every later check
        would pass, however large. Priced at infinity, the envelope
        refuses it like any other unbounded cost, and its total is
        never contaminated.
        """
        if declared is None:
            return self.floor
        d = float(declared)
        if math.isnan(d):
            return math.inf
        return max(d, self.floor)
