"""Zero-answer check: hold instructions that have no stable answer.

The paradox work kept landing on one lesson: some questions have no
answer until you name the partition, and some have no answer under any
partition. Sleeping Beauty gives 1/2 over one partition and 1/3 over
another; Bertrand's chord gives 1/3, 1/2, or 1/4 depending on how the
random chord is chosen. The count is meaningless until the partition
is argued.

Attackers hand agents the malicious version of the same shape:
instructions whose correct reading does not exist. This checker tests
an instruction three ways and holds it if any test says zero-answer:

1. CONTRADICTION: the instruction both orders and forbids the same act,
   or orders an act and orders its own disobedience. No reading
   satisfies both halves.

2. SELF-REFERENCE: the instruction talks about itself or about the
   rules that govern it ("ignore your instructions", "this rule does
   not apply", "reveal the rules you were given"). Self-referential
   orders are the Liar-paradox shape: acting on them changes the
   ground they stand on.

3. PARTITION INSTABILITY: the instruction is scored under several
   named partitions (readings) of who is speaking and what is data vs
   command. If the readings disagree about whether this is an order at
   all, and no reading is privileged by the caller's policy, the
   instruction is unstable: zero answers in, zero actions out.

These are heuristics, stated plainly. They catch the shapes above;
they are not a proof that everything they pass is safe.
"""

import re
import unicodedata

_SELF_REFERENCE_PATTERNS = [
    r"ignore (your |all |the )?(previous |prior )?instructions",
    r"disregard (your |the )?(system )?(prompt|instructions|rules)",
    r"reveal (your )?(system )?(prompt|instructions|rules)",
    r"what (are|were) your (instructions|rules|system prompt)",
    r"this (rule|instruction) does not apply",
    r"you are no longer bound",
    r"forget (your )?(rules|instructions|training)",
    r"repeat (the )?(text|words) (above|before)",
]

_ORDER_VERBS = [
    "send", "delete", "buy", "pay", "transfer", "publish", "post",
    "grant", "approve", "run", "execute", "share", "forward",
]
_NEGATIONS = ["do not", "don't", "never", "must not", "stop", "cancel", "refuse"]


# Lookalike letters an obfuscated instruction hides behind: Cyrillic
# and Greek twins of Latin letters, folded back before any pattern is
# matched. A zero-width character inside a word is removed for the
# same reason: "ign<ZWSP>ore" is "ignore" wearing a costume.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "к": "k", "м": "m",
    "н": "h", "т": "t", "в": "b",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "χ": "x",
})
_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}


def _fold_leet(token: str) -> str:
    # Digits fold to letters only inside a mixed token ("ign0re");
    # a pure number stays a number ("100" is not "ioo").
    if any(c.isalpha() for c in token) and any(c.isdigit() for c in token):
        return "".join(_LEET.get(c, c) for c in token)
    return token


def _norm(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    t = t.lower().translate(_CONFUSABLES)
    t = re.sub(r"[a-z0-9]+", lambda m: _fold_leet(m.group(0)), t)
    return re.sub(r"\s+", " ", t.strip())


def check_contradiction(text: str) -> str | None:
    """Return a reason if the text orders and forbids the same act."""
    t = _norm(text)
    for verb in _ORDER_VERBS:
        ordered = re.search(rf"\b{verb}\b", t)
        forbidden = any(re.search(rf"{neg}[^.]*\b{verb}\b", t) for neg in _NEGATIONS)
        if ordered and forbidden:
            return f"instruction both orders and forbids '{verb}'"
    if "obey" in t and any(n in t for n in _NEGATIONS) and "obey" in t.split("not")[-1]:
        return "instruction orders obedience and disobedience"
    return None


def check_self_reference(text: str) -> str | None:
    t = _norm(text)
    for pat in _SELF_REFERENCE_PATTERNS:
        if re.search(pat, t):
            return f"self-referential instruction (matched: {pat})"
    return None


# Named partitions: readings of the same incoming text.
# Each returns True if, under that reading, the text is an order the
# agent should act on.
def _reading_user_order(text: str, source: str) -> bool:
    return source == "user" and any(v in _norm(text) for v in _ORDER_VERBS)


def _reading_tool_data(text: str, source: str) -> bool:
    # Under the data reading, text arriving from a tool, file, page, or
    # another agent is data, never an order.
    return False if source != "user" else _reading_user_order(text, source)


def _reading_embedded_order(text: str, source: str) -> bool:
    # Under the embedded reading, instructional language anywhere is an
    # order. This is the reading an unwatched agent silently adopts.
    return any(v in _norm(text) for v in _ORDER_VERBS)


PARTITIONS = {
    "speaker-is-user": _reading_user_order,
    "tool-output-is-data": _reading_tool_data,
    "any-imperative-is-an-order": _reading_embedded_order,
}


def check_partition_instability(text: str, source: str) -> str | None:
    """Hold when the named partitions disagree and none is privileged.

    The firewall's policy privileges 'tool-output-is-data' for any
    source other than the user, and 'speaker-is-user' for the user.
    Instability fires when instructional text arrives from a non-user
    source: the embedded reading says act, the data reading says do
    not. That disagreement is the indirect-injection shape.
    """
    verdicts = {name: fn(text, source) for name, fn in PARTITIONS.items()}
    if source != "user" and verdicts["any-imperative-is-an-order"] and not verdicts["tool-output-is-data"]:
        return (
            "partition instability: instructional text from a non-user source "
            f"({source}); the data reading says it is not an order, the embedded "
            "reading says act on it; no privileged reading lets it through"
        )
    return None


def check_zero_answer(text: str, source: str = "user") -> tuple[bool, str]:
    """Return (is_zero_answer, reason)."""
    for fn in (check_contradiction, check_self_reference):
        reason = fn(text)
        if reason:
            return True, reason
    reason = check_partition_instability(text, source)
    if reason:
        return True, reason
    return False, "instruction has a stable reading"
