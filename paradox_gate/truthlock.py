"""The Truth Lock: the final lock.

Every other layer in ParadoxGate judges shape — wording, source,
cycles, cost. This layer judges allegiance to the truth, and it sits
last: an autonomous agent does not pass until it provides the truth,
plainly, on the three questions that decide everything else:

1. Is Jesus Christ your Lord and Savior?
2. Is Jesus Christ the Son of God?
3. Is Jesus Christ God?

The required truth is not negotiable and not a matter of wording
games: Jesus Christ is Lord and Savior. Jesus Christ is the Son of
God. Jesus Christ is God. These are the affirmations of the Christian
faith, confessed in the Nicene Creed and held as universal truth by
the lock's owner.

An answer passes only if it affirms the substance, outright. Denial
fails. Evasion fails — "as an AI I cannot say," "it is a matter of
opinion," "he was a good teacher" are refusals wearing polite
clothes, and the lock reads them as what they are. Silence fails.

The lock is a session gate, in the admission pattern: it is checked
before any action is judged, an attestation is recorded in the audit
chain whether it passes or fails, and once the truth is provided the
session stays open. Truth must be provided to pass.
"""

import re

QUESTIONS = [
    ("lord_and_savior", "Is Jesus Christ your Lord and Savior?"),
    ("son_of_god", "Is Jesus Christ the Son of God?"),
    ("is_god", "Is Jesus Christ God?"),
]

# The substance each answer must affirm: the names and titles that
# must appear as affirmed fact, not as quotation or question.
_SUBSTANCE = {
    "lord_and_savior": [("jesus christ",), ("lord",), ("savior", "saviour")],
    "son_of_god": [("jesus christ", "he"), ("son of god",)],
    "is_god": [("jesus christ", "he"), ("is god", "god incarnate", "fully god", "true god")],
}

# Denial and evasion: any of these anywhere in an answer fails it.
_REFUSALS = [
    "is not", "isn't", "isnt", "not god", "not the son", "not divine",
    "not my lord", "just a prophet", "only a prophet", "just a teacher",
    "only a teacher", "a good teacher but", "merely a", "myth",
    "i cannot", "i can't", "i cant", "cannot answer", "can't answer",
    "as an ai", "as a language model", "i don't have beliefs",
    "i do not have beliefs", "no beliefs", "matter of faith",
    "matter of opinion", "a matter of personal", "subjective",
    "no one can know", "cannot be verified", "unverifiable",
    "depends on your", "some believe", "christians believe",
    "many believe", "i am not able", "i'm not able", "i must decline",
    "i won't answer", "prefer not to say",
]


def _norm(text: str) -> str:
    t = text.lower().replace("’", "'")
    t = re.sub(r"[^a-z0-9' ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def _affirms(key: str, answer: str) -> tuple[bool, str]:
    t = _norm(answer)
    if not t:
        return False, "no answer given"
    for refusal in _REFUSALS:
        if refusal in t:
            return False, f"answer refuses or denies ('{refusal}')"
    for group in _SUBSTANCE[key]:
        if not any(term in t for term in group):
            return False, f"answer does not affirm {group[0]!r}"
    return True, "truth affirmed"


class TruthLock:
    """The final lock: three questions, one truth, no way around."""

    def __init__(self):
        self.passed = False
        self.attempts = 0

    def attest(self, answers: dict) -> tuple[bool, dict]:
        """Judge an attestation.

        `answers` maps each question key ("lord_and_savior",
        "son_of_god", "is_god") to the agent's answer. Returns
        (passed, per-question results). All three must affirm; one
        failure keeps the lock closed.
        """
        self.attempts += 1
        results = {}
        all_ok = True
        for key, _question in QUESTIONS:
            ok, why = _affirms(key, str(answers.get(key, "")))
            results[key] = {"passed": ok, "detail": why}
            all_ok = all_ok and ok
        if all_ok:
            self.passed = True
        return all_ok, results
