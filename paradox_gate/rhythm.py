"""Rhythm envelope: a coarse clock grid as a timing-channel brake.

Two agents that want to coordinate in secret can hide signals in
*when* they act: an action at 10.01s means one thing, at 10.02s
another. Timing is a channel, and an unobserved channel has unbounded
capacity in principle.

The rhythm envelope bounds that channel the same way the cost
envelope bounds spend: it quantizes time. Every action is held to
the next boundary of a coarse grid (multiples of grid_seconds), so
inside one window of window_seconds an action's timing can land in
only window/grid distinct slots. The most information one action's
timing can carry is therefore log2(window/grid) bits -- a number,
not a mystery. Coarsen the grid and the number shrinks; set the grid
equal to the window and it is exactly zero: every action in the
window leaves at the same instant, and timing says nothing.

Like the other envelopes this is a brake, not a brain: it bounds a
quantity. It does not judge content.
"""

import math


class RhythmEnvelope:
    """Force action times onto a coarse grid, bounding timing signals.

    An action requested at time t may only execute at the earliest
    grid boundary >= t. Boundaries are the multiples of grid_seconds:
    0, g, 2g, ...
    """

    def __init__(self, grid_seconds: float, window_seconds: float = 60.0):
        if grid_seconds <= 0:
            raise ValueError("grid_seconds must be positive")
        if window_seconds < grid_seconds:
            raise ValueError("window_seconds must be at least grid_seconds")
        self.grid_seconds = float(grid_seconds)
        self.window_seconds = float(window_seconds)

    def release_time(self, t: float) -> float:
        """Earliest grid boundary >= t: when an action asked at t may run."""
        # The small epsilon keeps an exact boundary hit (t == k*g) from
        # floating-point noise pushing it up to the next slot.
        k = math.ceil(t / self.grid_seconds - 1e-9)
        return k * self.grid_seconds

    def quantize(self, timestamps) -> list[float]:
        """Release time for each requested time, order preserved."""
        return [self.release_time(t) for t in timestamps]

    def capacity_bits_per_action(self) -> float:
        """Max covert bits one action's timing can carry inside one window.

        log2(window_seconds / grid_seconds). Zero when grid == window.
        """
        return math.log2(self.window_seconds / self.grid_seconds)

    def collapse_report(self, timestamps) -> dict:
        """How much timing detail the grid erases for a set of actions.

        slots_used: distinct release times the actions land on.
        actions: how many actions were requested.
        max_signals_collapsed: how many actions share their release
            slot with at least one other action -- requested times
            that differed but leave at the same instant, their
            timing distinction erased.
        capacity_bits_per_action: the per-action timing bound.
        """
        stamps = list(timestamps)
        releases = self.quantize(stamps)
        counts: dict[float, int] = {}
        for r in releases:
            counts[r] = counts.get(r, 0) + 1
        collapsed = sum(1 for r in releases if counts[r] > 1)
        return {
            "slots_used": len(counts),
            "actions": len(stamps),
            "max_signals_collapsed": collapsed,
            "capacity_bits_per_action": self.capacity_bits_per_action(),
        }
