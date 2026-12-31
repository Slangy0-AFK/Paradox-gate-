"""ParadoxGate: an autonomous agent firewall built on base-math cycles,
zero-answer paradox detection, and the floored zeta envelope."""

from .firewall import ALLOW, BLOCK, HOLD, Firewall

__all__ = ["Firewall", "ALLOW", "HOLD", "BLOCK"]
__version__ = "0.1.0"
