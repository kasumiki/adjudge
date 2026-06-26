"""Active verification: safe, in-scope confirming requests behind the safety stack."""

from adjudge.verify.runner import VerifySummary, run_verify
from adjudge.verify.safety import ScopeGuard

__all__ = ["run_verify", "VerifySummary", "ScopeGuard"]
