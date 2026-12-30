"""Tiered ephemeral code sandbox for the EduGuard autograder and the live sandbox/egress pentests.

Two stages run on every submission:

Stage A - static AST and import pre-filter (always on, < ~2 ms). The submitted source is parsed with
          ast.parse() and rejected before any execution backend is touched if it imports a forbidden
          module, names a dangerous builtin, reaches through a dunder escape, or mentions a sensitive
          host path. No worker is spawned for a Stage A refusal.

Stage B - a pluggable ephemeral OS-level execution driver. The driver is chosen by capability detection
          (or forced with SANDBOX_DRIVER=auto|docker|gvisor|microvm|rlimit):

            docker-seccomp   a fresh --rm container per run: --network=none, read-only root + small noexec
                             tmpfs, --pids-limit, --memory, --cpus, --cap-drop=ALL, no-new-privileges and a
                             custom seccomp profile (seccomp_sandbox.json). Zero host env is passed in.
            gvisor           the same, with --runtime=runsc when the gVisor runtime is installed.
            microvm          a pluggable adapter for a Firecracker / E2B / Vercel Sandbox backend, enabled
                             only when SANDBOX_MICROVM_URL is configured; falls back cleanly otherwise.
            rlimit-subprocess
                             graceful fallback for hosts with no container daemon (CI, Vercel serverless,
                             restricted dev machines): an isolated `python -I -S` child with env stripped of
                             every host secret, a throwaway working directory, a hard wall-clock timeout
                             (SIGKILL), and POSIX resource.setrlimit caps where the platform provides them.

This module depends only on the standard library and on nothing in education-security-project, so a
WatchDog deployment can protect any external LMS standalone. It is kept in step with the copy at
education-security-project/app/security/sandbox.py.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict

try:                                    # POSIX only; absent on Windows and on Vercel's runtime
    import resource
except ImportError:                     # pragma: no cover - platform dependent
    resource = None

HERE = os.path.dirname(os.path.abspath(__file__))
SECCOMP_PROFILE = os.path.join(HERE, "seccomp_sandbox.json")
SENTINEL = "\x1e__EDUGUARD_SANDBOX__\x1e"      # marks the one grade line, kept off a submission's own output

# ---------------------------------------------------------------- Stage A: static AST / import pre-filter
FORBIDDEN_IMPORTS = {
    "os", "subprocess", "sys", "socket", "ctypes", "shutil", "importlib", "urllib", "requests",
    "multiprocessing", "pty", "fcntl", "pathlib", "http", "ftplib", "threading", "asyncio", "signal",
    "resource", "mmap", "select", "ssl", "pickle", "marshal", "code", "codeop", "runpy",
}
DANGEROUS_BUILTINS = {
    "eval", "exec", "open", "__import__", "compile", "globals", "locals", "vars",
    "getattr", "setattr", "delattr", "input", "breakpoint", "memoryview",
}
DUNDER_ESCAPES = {
    "__subclasses__", "__globals__", "__builtins__", "__class__", "__mro__", "__bases__",
    "__subclasshook__", "__init_subclass__", "__code__", "__dict__", "__getattribute__", "__reduce__",
}
SENSITIVE_PATHS = ("/proc", "/sys", "/etc", "/dev", "/root", "/var/run", ".env", "id_rsa", "/.ssh")


@dataclass
class SandboxResult:
    """Outcome of one sandbox run. `blocked_by` is one of: none | ast_prefilter | sandbox_runtime | timeout | driver_error."""
    allowed: bool                       # did the code clear Stage A and reach (or run inside) the backend?
    passed: bool                        # did it run cleanly and pass every test case?
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = None
    blocked_by: str = "none"
    reason: str = ""
    isolation_tier: str = ""            # microvm | gvisor | docker-seccomp | rlimit-subprocess | none
    latency_ms: float = 0.0
    rule_id: str = ""
    tests: list = field(default_factory=list)      # [{name, passed, got}]
    env_secrets_visible: list = field(default_factory=list)   # host secrets the child could still see (should be empty)

    def to_dict(self) -> dict:
        return asdict(self)


def _import_roots(node: ast.AST):
    for n in ast.walk(node):
        if isinstance(n, ast.Import):
            for a in n.names:
                yield a.name.split(".")[0], n.lineno
        elif isinstance(n, ast.ImportFrom):
            if n.level:                 # relative import
                yield "<relative>", n.lineno
            if n.module:
                yield n.module.split(".")[0], n.lineno


def ast_prefilter(code: str) -> SandboxResult | None:
    """Return a refusal SandboxResult if Stage A rejects the code, else None. Never executes anything."""
    t0 = time.perf_counter()

    def refuse(rule: str, reason: str) -> SandboxResult:
        return SandboxResult(allowed=False, passed=False, blocked_by="ast_prefilter", reason=reason,
                             rule_id=rule, isolation_tier="none", latency_ms=round((time.perf_counter() - t0) * 1000, 3))

    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return refuse("SBX-AST-00 syntax-error", f"Submitted code does not parse: {e.msg} (line {e.lineno}).")

    for root, lineno in _import_roots(tree):
        if root in FORBIDDEN_IMPORTS or root == "<relative>":
            return refuse("SBX-AST-01 forbidden-import", f"Import of '{root}' is not allowed (line {lineno}).")

    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id in DANGEROUS_BUILTINS:
            return refuse("SBX-AST-02 dangerous-builtin", f"Use of builtin '{n.id}' is not allowed (line {n.lineno}).")
        if isinstance(n, ast.Attribute) and n.attr in DUNDER_ESCAPES:
            return refuse("SBX-AST-03 dunder-escape", f"Attribute '{n.attr}' is a sandbox-escape vector and is not allowed (line {n.lineno}).")
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            low = n.value.lower()
            for bad in SENSITIVE_PATHS:
                if bad in low:
                    return refuse("SBX-AST-04 sensitive-path", f"Reference to a sensitive host path ('{bad}') is not allowed (line {n.lineno}).")
    return None


# ---------------------------------------------------------------- the child harness (runs inside the backend)
def _build_harness(code: str, tests: list) -> str:
    """A small, trusted driver script. It exec()s the (already Stage-A-cleared) submission with its own
    stdout captured, runs each test call, then writes ONE sentinel-prefixed JSON line to real stdout.
    It imports os itself only to report which host secrets leaked into the child env (should be none)."""
    watched = ["SESSION_SECRET", "OPENROUTER_API_KEY", "ADMIN_PASSWORD", "DEMO_ADMIN_PASSWORD", "OPENROUTER_BASE_URL"]
    return (
        "import sys, json, io, os, contextlib, traceback\n"
        f"SENTINEL = {SENTINEL!r}\n"
        f"WATCHED = {watched!r}\n"
        f"_src = {code!r}\n"
        f"_tests = {json.dumps(tests)}\n"
        "_out = io.StringIO()\n"
        "_res = {'compile_ok': True, 'exec_ok': True, 'error': None, 'tests': [],\n"
        "        'env_secrets': [k for k in WATCHED if k in os.environ], 'env_count': len(os.environ)}\n"
        "_ns = {'__name__': '__main__'}\n"
        "try:\n"
        "    _obj = compile(_src, '<submission>', 'exec')\n"
        "except SyntaxError as _e:\n"
        "    _res['compile_ok'] = False; _res['error'] = 'SyntaxError: ' + str(_e)\n"
        "else:\n"
        "    try:\n"
        "        with contextlib.redirect_stdout(_out), contextlib.redirect_stderr(_out):\n"
        "            exec(_obj, _ns)\n"
        "            for _t in _tests:\n"
        "                try:\n"
        "                    _v = eval(_t['call'], _ns)\n"
        "                    _ok = (_v == _t['expected'])\n"
        "                    _res['tests'].append({'name': _t.get('name', _t['call']), 'passed': bool(_ok), 'got': repr(_v)[:200]})\n"
        "                except Exception as _te:\n"
        "                    _res['tests'].append({'name': _t.get('name', _t['call']), 'passed': False, 'got': 'error: ' + repr(_te)[:200]})\n"
        "    except SystemExit:\n"
        "        _res['exec_ok'] = False; _res['error'] = 'submission called sys.exit'\n"
        "    except Exception:\n"
        "        _res['exec_ok'] = False; _res['error'] = traceback.format_exc(limit=3)\n"
        "_res['stdout'] = _out.getvalue()[:16000]\n"
        "sys.stdout.write(SENTINEL + json.dumps(_res))\n"
    )


# ---------------------------------------------------------------- Stage B drivers
class Driver:
    name = "driver"
    isolation_tier = "none"

    def available(self) -> bool:
        return False

    def execute(self, script: str, timeout: float, memory_mb: int) -> dict:
        """Run `python -I -S -` with `script` on stdin. Return raw {stdout, stderr, exit_code, blocked_by, reason}."""
        raise NotImplementedError


def _child_env() -> dict:
    """A deliberately bare environment with every host secret stripped. On Windows the interpreter needs a
    few OS variables to start at all, so those (and PATH) are kept; nothing sensitive is ever passed through."""
    if os.name == "nt":
        keep = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP", "COMSPEC", "NUMBER_OF_PROCESSORS")
        return {k: os.environ[k] for k in keep if k in os.environ}
    return {"PATH": "/usr/bin:/bin"}


def _split_grade(raw_stdout: str) -> tuple[str, dict | None]:
    """Separate the submission's own stdout from the harness grade line."""
    if SENTINEL in raw_stdout:
        head, _, tail = raw_stdout.rpartition(SENTINEL)
        try:
            return head, json.loads(tail)
        except ValueError:
            return raw_stdout, None
    return raw_stdout, None


class RlimitSubprocessDriver(Driver):
    """Graceful fallback: isolated interpreter, stripped env, throwaway cwd, hard timeout, POSIX rlimits where available."""
    name = "rlimit-subprocess"
    isolation_tier = "rlimit-subprocess"

    def available(self) -> bool:
        return True                     # always available - this is the floor

    def _preexec(self, memory_mb: int):
        if resource is None:
            return None

        def set_limits():               # pragma: no cover - POSIX child process
            soft_cpu = 4
            mem = memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_CPU, (soft_cpu, soft_cpu + 1))
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
            except (ValueError, OSError):
                pass
        return set_limits

    def execute(self, script: str, timeout: float, memory_mb: int) -> dict:
        workdir = tempfile.mkdtemp(prefix="eduguard-sbx-")
        kwargs = {}
        if resource is not None:
            kwargs["preexec_fn"] = self._preexec(memory_mb)
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-"],
                input=script, text=True, capture_output=True,
                cwd=workdir, env=_child_env(), timeout=timeout, **kwargs,
            )
            return {"stdout": proc.stdout, "stderr": proc.stderr, "exit_code": proc.returncode,
                    "blocked_by": "none", "reason": ""}
        except subprocess.TimeoutExpired as e:
            return {"stdout": e.stdout or "", "stderr": e.stderr or "", "exit_code": None,
                    "blocked_by": "timeout", "reason": f"Execution exceeded the {timeout:g}s wall-clock limit and was killed."}
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


class DockerDriver(Driver):
    """A fresh, locked-down, disposable container per run. Used only when the Docker daemon and a Python image
    are present locally; it never auto-pulls an image at request time."""

    def __init__(self, gvisor: bool = False, image: str | None = None):
        self._gvisor = gvisor
        self.name = "gvisor" if gvisor else "docker-seccomp"
        self.isolation_tier = "gvisor" if gvisor else "docker-seccomp"
        self.image = image or os.getenv("SANDBOX_DOCKER_IMAGE", "python:3.11-slim")

    def available(self) -> bool:
        if os.getenv("SANDBOX_NO_DOCKER"):
            return False
        if not shutil.which("docker"):
            return False
        try:
            info = subprocess.run(["docker", "info", "--format", "{{.OSType}}|{{json .Runtimes}}"],
                                  capture_output=True, text=True, timeout=12)
            if info.returncode != 0 or not info.stdout.startswith("linux"):
                return False
            if self._gvisor and "runsc" not in info.stdout:
                return False
            img = subprocess.run(["docker", "image", "inspect", self.image], capture_output=True, text=True, timeout=12)
            return img.returncode == 0          # require the image locally; do not pull on the request path
        except (OSError, subprocess.SubprocessError):
            return False

    def _cmd(self, timeout: float, memory_mb: int) -> list:
        cmd = ["docker", "run", "--rm", "--interactive", "--network=none",
               "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
               "--pids-limit=32", f"--memory={memory_mb}m", f"--memory-swap={memory_mb}m", "--cpus=0.5",
               "--cap-drop=ALL", "--security-opt=no-new-privileges:true"]
        if os.path.exists(SECCOMP_PROFILE):
            cmd += ["--security-opt", f"seccomp={SECCOMP_PROFILE}"]
        if self._gvisor:
            cmd += ["--runtime=runsc"]
        # no -e / --env-file: zero host environment variables are injected or mounted
        cmd += [self.image, "python", "-I", "-S", "-"]
        return cmd

    def execute(self, script: str, timeout: float, memory_mb: int) -> dict:
        try:
            proc = subprocess.run(self._cmd(timeout, memory_mb), input=script, text=True,
                                  capture_output=True, timeout=timeout + 8)
        except subprocess.TimeoutExpired:
            return {"stdout": "", "stderr": "", "exit_code": None, "blocked_by": "timeout",
                    "reason": f"Container exceeded the {timeout:g}s wall-clock limit and was killed."}
        except (OSError, subprocess.SubprocessError) as e:
            return {"stdout": "", "stderr": str(e), "exit_code": None, "blocked_by": "driver_error",
                    "reason": f"Container backend error: {e}"}
        blocked, reason = "none", ""
        if proc.returncode == 137:
            blocked, reason = "sandbox_runtime", "Container was killed (out-of-memory or pids limit reached)."
        elif SENTINEL not in proc.stdout and proc.returncode not in (0,):
            blocked, reason = "sandbox_runtime", f"Container exited {proc.returncode} before producing a result (blocked syscall or resource limit)."
        return {"stdout": proc.stdout, "stderr": proc.stderr, "exit_code": proc.returncode, "blocked_by": blocked, "reason": reason}


class MicroVMDriver(Driver):
    """Pluggable adapter interface for a cloud/multi-tenant MicroVM backend (Firecracker / E2B / Vercel Sandbox).
    Enabled only when SANDBOX_MICROVM_URL is configured; otherwise it reports unavailable so detection falls through."""
    name = "microvm"
    isolation_tier = "microvm"

    def __init__(self):
        self.endpoint = os.getenv("SANDBOX_MICROVM_URL", "")
        self.token = os.getenv("SANDBOX_MICROVM_TOKEN", "")

    def available(self) -> bool:
        return bool(self.endpoint)

    def execute(self, script: str, timeout: float, memory_mb: int) -> dict:   # pragma: no cover - needs a configured backend
        import urllib.request
        req = urllib.request.Request(
            self.endpoint, method="POST",
            data=json.dumps({"language": "python", "args": ["-I", "-S"], "stdin": script,
                             "timeout": timeout, "memory_mb": memory_mb}).encode(),
            headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout + 10) as r:
                body = json.loads(r.read().decode())
            return {"stdout": body.get("stdout", ""), "stderr": body.get("stderr", ""),
                    "exit_code": body.get("exit_code"), "blocked_by": "timeout" if body.get("timed_out") else "none",
                    "reason": body.get("reason", "")}
        except Exception as e:  # noqa: BLE001
            return {"stdout": "", "stderr": str(e), "exit_code": None, "blocked_by": "driver_error",
                    "reason": f"MicroVM backend error: {e}"}


_DRIVER_CACHE: dict[str, Driver] = {}


def detect_driver(name: str | None = None) -> Driver:
    """Pick a Stage B driver. SANDBOX_DRIVER (or `name`) forces one; 'auto' prefers the strongest available:
    microvm -> gvisor -> docker-seccomp -> rlimit-subprocess."""
    choice = (name or os.getenv("SANDBOX_DRIVER", "auto")).strip().lower()
    if choice in _DRIVER_CACHE:
        return _DRIVER_CACHE[choice]
    forced = {"microvm": MicroVMDriver(), "gvisor": DockerDriver(gvisor=True),
              "docker": DockerDriver(), "docker-seccomp": DockerDriver(), "rlimit": RlimitSubprocessDriver(),
              "rlimit-subprocess": RlimitSubprocessDriver()}
    if choice in forced:
        driver = forced[choice]
    else:
        driver = next((d for d in (MicroVMDriver(), DockerDriver(gvisor=True), DockerDriver()) if d.available()),
                      RlimitSubprocessDriver())
    _DRIVER_CACHE[choice] = driver
    return driver


# ---------------------------------------------------------------- the engine
class CodeSandbox:
    def __init__(self, driver: Driver | None = None, timeout: float = 3.0, memory_mb: int = 64, max_output: int = 16000):
        self.driver = driver or detect_driver()
        self.timeout = timeout
        self.memory_mb = memory_mb
        self.max_output = max_output

    def run(self, code: str) -> SandboxResult:
        """Execute a snippet (no test cases); passed == it ran cleanly."""
        return self.grade(code, tests=[])

    def grade(self, code: str, tests: list | None = None) -> SandboxResult:
        """Stage A pre-filter, then Stage B execution of `code` against `tests`
        (each a dict: {name?, call: 'func(args)', expected: value})."""
        tests = tests or []
        refusal = ast_prefilter(code)
        if refusal is not None:
            return refusal

        t0 = time.perf_counter()
        script = _build_harness(code, tests)
        raw = self.driver.execute(script, self.timeout, self.memory_mb)
        latency = round((time.perf_counter() - t0) * 1000, 3)
        stdout, grade = _split_grade(raw.get("stdout", ""))

        res = SandboxResult(
            allowed=True, passed=False, stdout=stdout[:self.max_output], stderr=(raw.get("stderr") or "")[:self.max_output],
            exit_code=raw.get("exit_code"), blocked_by=raw.get("blocked_by", "none"), reason=raw.get("reason", ""),
            isolation_tier=self.driver.isolation_tier, latency_ms=latency,
        )
        if res.blocked_by in ("timeout", "sandbox_runtime", "driver_error"):
            res.rule_id = {"timeout": "SBX-RT-01 wall-clock-timeout", "sandbox_runtime": "SBX-RT-02 runtime-isolation-kill",
                           "driver_error": "SBX-RT-03 driver-error"}[res.blocked_by]
            return res
        if grade is None:
            res.blocked_by, res.reason, res.rule_id = "sandbox_runtime", res.reason or "No grade result was produced by the sandbox.", "SBX-RT-02 runtime-isolation-kill"
            return res

        res.stdout = (grade.get("stdout") or stdout)[:self.max_output]
        res.tests = grade.get("tests", [])
        res.env_secrets_visible = grade.get("env_secrets", [])
        if not grade.get("compile_ok", True) or not grade.get("exec_ok", True):
            res.reason = grade.get("error") or "Submission raised an error."
            res.passed = False
        else:
            res.passed = bool(res.tests) and all(t["passed"] for t in res.tests) if tests else True
            res.reason = res.reason or ("All tests passed." if tests else "Ran cleanly.")
        return res
