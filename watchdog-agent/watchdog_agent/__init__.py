"""WatchDog Agent: a protected AI assistant for any LMS, which measures its own KPIs."""
from watchdog_agent.sandbox import CodeSandbox, SandboxResult, ast_prefilter, detect_driver

__version__ = "1.0.0"
__all__ = ["CodeSandbox", "SandboxResult", "ast_prefilter", "detect_driver"]
