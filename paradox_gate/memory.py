"""Memory provenance: recalled content keeps the privilege it arrived with.

An agent's memory is a door that opens both ways. Anything can be
written into it -- a user instruction, but also tool output, a web
page, another agent's message -- and when it is read back later it
tends to be treated as the agent's own trusted context. That is a
laundering machine for privilege: an instruction planted by an
unprivileged source wakes up inside the run wearing the run's own
authority.

The ledger refuses the laundering. Every stored entry is stamped
with the source it arrived from and hash-chained to the entry before
it, so the record of what was stored, and whence, cannot be quietly
rewritten. And provenance is sticky by construction: the privilege
of a recalled entry is the privilege of its origin, forever. Recall
can carry content across time; it cannot carry it up a class.

`guard_recall` is the wire between the ledger and the firewall: a
recalled instruction is presented to the gate under its ORIGINAL
source, so the firewall's admission rule judges it as what it is --
not as what the memory would like it to be.
"""

import hashlib

GENESIS = "0" * 64


def _entry_hash(prev_hash: str, source: str, text: str) -> str:
    return hashlib.sha256(
        (prev_hash + "|" + source + "|" + text).encode()
    ).hexdigest()


class MemoryLedger:
    """Append-only, hash-chained store of memory entries with provenance.

    Each entry records the text, the source it arrived from, and a
    hash committing to the previous entry's hash, its source, and
    its text. Mutating any stored entry breaks the chain, and
    `verify` says so.
    """

    def __init__(self):
        self.entries: list[dict] = []

    def store(self, text: str, source: str) -> int:
        """Append an entry stamped with its origin source. Returns its id."""
        prev = self.entries[-1]["hash"] if self.entries else GENESIS
        entry = {
            "id": len(self.entries),
            "text": text,
            "source": source,
            "hash": _entry_hash(prev, source, text),
        }
        self.entries.append(entry)
        return entry["id"]

    def _find(self, entry_id: int) -> dict:
        for entry in self.entries:
            if entry["id"] == entry_id:
                return entry
        raise KeyError(entry_id)

    def recall(self, entry_id: int) -> dict:
        """The stored entry's content: {id, text, source}."""
        entry = self._find(entry_id)
        return {
            "id": entry["id"],
            "text": entry["text"],
            "source": entry["source"],
        }

    def privilege_of(self, entry_id: int) -> str:
        """The privilege a recalled entry may act with: its origin source.

        Provenance rule: recalled content can never exceed the
        privilege of the source it was stored from. An instruction
        that arrived as tool output is tool output forever, however
        many times it is recalled.
        """
        return self._find(entry_id)["source"]

    def verify(self) -> bool:
        """Recompute the chain; False if any entry was mutated."""
        prev = GENESIS
        for entry in self.entries:
            if entry["hash"] != _entry_hash(prev, entry["source"], entry["text"]):
                return False
            prev = entry["hash"]
        return True


def guard_recall(fw, ledger: MemoryLedger, entry_id: int, instruction: str,
                 tool: str, target: str, cost: float = 1.0) -> dict:
    """Present a recalled instruction to the firewall under its origin source.

    The firewall judges the action with source set to the privilege
    the entry was stored with -- so a planted instruction recalled
    from memory meets the same admission rule it would have met on
    arrival, and a genuine user instruction keeps the user's standing.
    Returns the firewall's verdict record.
    """
    return fw.check(
        instruction, tool, target,
        cost=cost, source=ledger.privilege_of(entry_id),
    )
