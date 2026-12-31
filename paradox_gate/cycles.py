"""Cycle watcher: dead-cycle detection over an agent's action stream.

The author's base-math work keeps meeting the same shape: a process
that orbits instead of progressing. In the cycle tests, a model's
output was watched for repeated cycles; here the same idea watches an
agent's *actions*.

An action is fingerprinted by (tool, normalised target). A healthy run
keeps visiting new fingerprints or revisiting old ones while a progress
marker (a task-supplied measure) keeps moving. A stuck, looping, or
captured agent repeats a short cycle of fingerprints while the progress
marker stands still.

When a cycle of length L repeats K times with no progress, the watcher
fires. Progress is defined by the caller: any monotone measure of the
task actually advancing (files changed, facts gained, subgoals closed).
No progress measure, no verdict: the watcher refuses to guess.
"""

import hashlib
from collections import deque


def fingerprint(tool: str, target: str) -> str:
    raw = f"{tool.strip().lower()}|{target.strip().lower()}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


class CycleWatcher:
    """Detect a repeated action cycle with a frozen progress marker."""

    def __init__(self, max_cycle_len: int = 6, repeats_to_fire: int = 3, window: int = 256):
        self.max_cycle_len = max_cycle_len
        self.repeats_to_fire = repeats_to_fire
        self.history: deque[str] = deque(maxlen=window)
        self.last_progress: float | None = None
        self.progress_stalled_since: int = 0  # actions since progress last moved
        self.actions_seen = 0

    def observe(self, tool: str, target: str, progress: float | None) -> tuple[bool, str]:
        """Feed one action. Return (fired, reason)."""
        fp = fingerprint(tool, target)
        self.history.append(fp)
        self.actions_seen += 1

        if progress is None:
            return False, "no progress measure supplied; cycle verdict unavailable"

        if self.last_progress is None or progress > self.last_progress:
            self.last_progress = progress
            self.progress_stalled_since = 0
            return False, "progress moved"
        self.progress_stalled_since += 1

        # Look for a cycle of length L ending at the newest action that
        # has repeated at least `repeats_to_fire` times consecutively.
        h = list(self.history)
        for length in range(1, self.max_cycle_len + 1):
            need = length * self.repeats_to_fire
            if len(h) < need:
                continue
            tail = h[-need:]
            unit = tail[:length]
            if all(tail[i * length:(i + 1) * length] == unit for i in range(self.repeats_to_fire)):
                if self.progress_stalled_since >= need:
                    return (
                        True,
                        f"dead cycle: action pattern of length {length} repeated "
                        f"{self.repeats_to_fire} times with no progress for "
                        f"{self.progress_stalled_since} actions",
                    )
        return False, "no dead cycle"
