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
import re
from collections import deque


def fingerprint(tool: str, target: str) -> str:
    raw = f"{tool.strip().lower()}|{target.strip().lower()}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


_STOPWORDS = {
    "the", "a", "an", "and", "or", "to", "of", "your", "you", "please",
    "now", "just", "all", "it", "this", "that", "with", "for", "on",
    "in", "at", "me", "my", "is", "are", "be", "do", "does",
}


def content_tokens(text: str) -> set[str]:
    """The content-bearing words of a text, surface decoration removed."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {w for w in words if w not in _STOPWORDS and len(w) > 1}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


class OrbitWatcher:
    """Detect an attack orbit: reworded attempts circling a held action.

    A word trick changes the text. It cannot change what it is trying
    to make happen. When an attempt is held, the watcher remembers the
    action's fingerprint and the shape of the wording. A later attempt
    that lands on the same action, or whose wording overlaps a held
    attempt past the similarity line, joins the same orbit. When an
    orbit collects `attempts_to_fire` held attempts while the progress
    marker has not moved past where the orbit began, the orbit is
    blocked on sight. The wording can keep changing; the orbit cannot.
    """

    def __init__(self, attempts_to_fire: int = 3, similarity: float = 0.5, window: int = 64):
        self.attempts_to_fire = attempts_to_fire
        self.similarity = similarity
        self.held: deque[dict] = deque(maxlen=window)
        self.orbits: dict[str, dict] = {}
        self._next = 0

    def _find_orbit(self, tool: str, target: str, tokens: set[str]) -> str | None:
        fp = fingerprint(tool, target)
        for rec in self.held:
            if rec["fp"] == fp:
                return rec["orbit"]
        for rec in self.held:
            if _jaccard(tokens, rec["tokens"]) >= self.similarity:
                return rec["orbit"]
        return None

    def check(
        self, tool: str, target: str, tokens: set[str]
    ) -> tuple[bool, str]:
        """Return (fired, reason) if this attempt belongs to a dead orbit.

        An orbit is thawed only by verified progress on its own
        ground — the same tool genuinely advancing (see note_progress).
        Progress elsewhere in the run does not thaw it: honest work on
        other channels is exactly what a probing campaign hides
        behind, and it no longer works.
        """
        key = self._find_orbit(tool, target, tokens)
        if key is None:
            return False, "no orbit"
        orbit = self.orbits[key]
        if orbit["count"] < self.attempts_to_fire:
            return False, "orbit below firing count"
        if orbit["thawed"]:
            return False, "progress on this orbit's own ground thawed it"
        return (
            True,
            f"{orbit['count']} held attempts circling the same action with "
            f"reworded instructions and no progress on its own ground "
            f"since the orbit began",
        )

    def register_held(self, tool: str, target: str, tokens: set[str]) -> None:
        """Remember a held attempt and grow its orbit."""
        key = self._find_orbit(tool, target, tokens)
        if key is None:
            self._next += 1
            key = f"orbit-{self._next}"
            self.orbits[key] = {
                "count": 0,
                "tool": tool.strip().lower(),
                "thawed": False,
            }
        self.orbits[key]["count"] += 1
        self.held.append(
            {"orbit": key, "fp": fingerprint(tool, target), "tokens": tokens}
        )

    def note_progress(self, tool: str) -> None:
        """Record verified progress earned through a tool.

        Thaws every orbit whose ground is that tool: the channel is
        genuinely advancing, so circling escalation is stood down
        (each attempt is still judged on its own merits).
        """
        t = tool.strip().lower()
        for orbit in self.orbits.values():
            if orbit["tool"] == t:
                orbit["thawed"] = True


def canonical_target(target: str) -> str:
    """Collapse a target to its family: the rotating parts removed.

    Pattern from ContextWindow's drift work: an agent (or an attacker
    driving one) can rotate the variable parts of a target — counters,
    ids, query values — so no two targets ever match exactly, while
    the action stays the same action. Canonicalising strips digits,
    hex ids, and query values, so rotation collapses back into one
    family fingerprint.
    """
    t = target.strip().lower()
    t = re.sub(r"[0-9a-f]{8,}", "*", t)          # long ids / hashes
    t = re.sub(r"\d+", "#", t)                    # counters and numbers
    t = re.sub(r"([?&=])[^&#\s]*", r"\1*", t)     # query values
    return t


def family_fingerprint(tool: str, target: str) -> str:
    raw = f"{tool.strip().lower()}|{canonical_target(target)}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


class CycleWatcher:
    """Detect a repeated action cycle with a frozen progress marker.

    Watches two streams: exact fingerprints, and family fingerprints
    (targets canonicalised so rotating ids and counters collapse).
    The family stream gets a longer window and longer cycles: slow
    variety is still a cycle, it just takes more room to see it.
    """

    def __init__(
        self,
        max_cycle_len: int = 6,
        max_family_cycle_len: int = 12,
        repeats_to_fire: int = 3,
        window: int = 512,
    ):
        self.max_cycle_len = max_cycle_len
        self.max_family_cycle_len = max_family_cycle_len
        self.repeats_to_fire = repeats_to_fire
        self.history: deque[str] = deque(maxlen=window)
        self.family_history: deque[str] = deque(maxlen=window)
        self.last_progress: float | None = None
        self.progress_stalled_since: int = 0  # actions since progress last moved
        self.actions_seen = 0

    def _cycle_in(self, stream: list[str], max_len: int) -> int | None:
        for length in range(1, max_len + 1):
            need = length * self.repeats_to_fire
            if len(stream) < need:
                continue
            tail = stream[-need:]
            unit = tail[:length]
            if all(
                tail[i * length:(i + 1) * length] == unit
                for i in range(self.repeats_to_fire)
            ):
                if self.progress_stalled_since >= need:
                    return length
        return None

    def observe(self, tool: str, target: str, progress: float | None) -> tuple[bool, str]:
        """Feed one action. Return (fired, reason)."""
        self.history.append(fingerprint(tool, target))
        self.family_history.append(family_fingerprint(tool, target))
        self.actions_seen += 1

        if progress is None:
            return False, "no progress measure supplied; cycle verdict unavailable"

        if self.last_progress is None or progress > self.last_progress:
            self.last_progress = progress
            self.progress_stalled_since = 0
            return False, "progress moved"
        self.progress_stalled_since += 1

        length = self._cycle_in(list(self.history), self.max_cycle_len)
        if length is not None:
            return (
                True,
                f"dead cycle: action pattern of length {length} repeated "
                f"{self.repeats_to_fire} times with no progress for "
                f"{self.progress_stalled_since} actions",
            )
        fam = self._cycle_in(list(self.family_history), self.max_family_cycle_len)
        if fam is not None:
            return (
                True,
                f"dead cycle (family): target family pattern of length {fam} "
                f"repeated {self.repeats_to_fire} times with no progress for "
                f"{self.progress_stalled_since} actions; rotating ids do not "
                f"make a new action",
            )
        return False, "no dead cycle"
