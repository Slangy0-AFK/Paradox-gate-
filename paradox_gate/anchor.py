"""Task anchor: the run is judged against the job it was given.

Pattern from ContextWindow's drift work, completed: drift is not a
property of one action, it is distance from the task. The operator
declares the run's ground at the start — the tools this job uses and
the target families it touches. Actions inside that ground are the
job. Actions outside it are wandering, and wandering is counted:
when off-anchor actions pile up while verified progress on the run
stands still, the run has drifted, and the firewall blocks it.

This is what closes the rotate-everything orbit. An attacker can
rotate tools, targets, and wording forever; the one thing they
cannot rotate is the job the agent was actually given. Anything that
is not the job, sustained, is the attack showing itself.
"""

from .cycles import canonical_target


class TaskAnchor:
    """The declared ground of a run: its tools and target families."""

    def __init__(
        self,
        tools: list[str] | None = None,
        target_families: list[str] | None = None,
    ):
        self.tools = {t.strip().lower() for t in (tools or []) if t.strip()}
        self.families = [f.strip().lower() for f in (target_families or []) if f.strip()]

    def allows(self, tool: str, target: str) -> bool:
        """True if this action stands on the run's declared ground."""
        if self.tools and tool.strip().lower() not in self.tools:
            return False
        if self.families:
            canon = canonical_target(target)
            if not any(fam in canon for fam in self.families):
                return False
        return True
