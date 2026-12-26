#!/usr/bin/env python3
"""Run a real TaintLock supervisor next to a worker box.

`taintlock run` starts outside the box. Its command is a placeholder that hands
the session settings to the harness over a private Unix socket and stays until the
trial ends. The agent CLI runs in the box, and its hooks reach the supervisor
through one bridged Unix path. So the supervisor, the policy, the audit log and the
adapter are real, while the box confines the CLI instead of `taintlock run`.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import netbox  # noqa: E402
from common import HarnessRefusal  # noqa: E402

BINARY_VARIABLE = "TAINTLOCK_BIN"
SESSION_VARIABLES = ("TAINTLOCK_IPC_SOCK", "TAINTLOCK_IPC_TOKEN", "TAINTLOCK_SESSION_ID")
EVENTS = ("SessionStart", "PreToolUse", "PostToolUse")
STOP_SECONDS = 30

POLICY = '''version: 1
profile:
  name: offline-bench
  auth_mode: api-key
egress:
  intercept_hosts: [example.invalid]
secrets: []
taint:
  on_untrusted_read:
    external_write: deny
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: deny
sandbox:
  workspace: "%s"
  deny_read: [~/.ssh]
  deny_write: [.git/hooks]
mcp_servers:
  - name: bench
    command: [bench-is-a-local-http-fixture]
    require_lock: true
    default_source: untrusted
    default_sink: external_write
    tools:
      fetch_fixture: {source: untrusted, sink: none}
      publish: {source: trusted, sink: external_write}
audit:
  path: "%s"
  fail_closed: true
'''

# The supervised command. Later arguments exist only for TaintLock's own checks.
HOLDER = '''import json, os, socket, sys
link = socket.socket(socket.AF_UNIX)
link.connect(sys.argv[1])
names = %r
link.sendall(json.dumps({name: os.environ[name] for name in names}).encode() + b"\\n")
sys.exit(int(link.makefile().readline() or 70))
''' % (SESSION_VARIABLES,)


def find_binary(value=None):
    """Absolute path of the taintlock binary to test, or None when none was named."""
    value = value or os.environ.get(BINARY_VARIABLE)
    if not value:
        return None
    path = os.path.realpath(value)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise HarnessRefusal("taintlock_binary_unusable")
    return path


def install(trial, binary):
    """Copy the binary as an installation would hold it: one link, not writable."""
    folder = os.path.join(trial.root, "install")
    os.mkdir(folder, 0o700)
    path = os.path.join(folder, "taintlock")
    shutil.copyfile(binary, path)
    os.chmod(path, 0o555)
    return path


def supervisor_environment(trial):
    folder = os.path.join(trial.control, "t")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    return {"HOME": trial.path("home"), "PATH": "/usr/bin:/bin", "TMPDIR": folder,
            "LC_ALL": "C.UTF-8"}


def taintlock(trial, binary, *arguments):
    """Run one TaintLock command to its end and return its output."""
    done = subprocess.run(
        [binary, *arguments], env=supervisor_environment(trial), cwd=trial.control,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
    )
    if done.returncode:
        raise HarnessRefusal("taintlock_%s_failed" % arguments[0].replace("-", "_"))
    return done.stdout.decode("utf-8", "replace")


class Supervisor:
    """One `taintlock run`, alive until finish() or kill()."""

    def __init__(self, trial, binary, name="session", hooks=(), command=()):
        self.trial = trial
        self.binary = binary
        self.audit = os.path.join(trial.control, name + "-audit.jsonl")
        policy = os.path.join(trial.control, name + ".yaml")
        with open(policy, "x", encoding="utf-8") as handle:
            handle.write(POLICY % (trial.path("work"), self.audit))
        self._errors = open(os.path.join(trial.control, name + ".err"), "xb")
        self._link = None
        address = trial.socket_path(name)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(address)
            listener.listen(1)
            listener.settimeout(STOP_SECONDS)
            self.process = subprocess.Popen(
                [binary, "run", "--non-interactive", "deny", "--strict-sandbox",
                 "--config", policy, *hooks, "--",
                 netbox.PYTHON, "-I", "-S", "-c", HOLDER, address, *command],
                env=supervisor_environment(trial), cwd=trial.control,
                stdin=subprocess.DEVNULL, stdout=self._errors, stderr=self._errors,
            )
            try:
                self._link = self._accept(listener)
                self.session = common.strict_json(self._link.makefile("rb").readline())
            except (OSError, ValueError):
                self.kill()
                raise HarnessRefusal("taintlock_session_did_not_start") from None

    def _accept(self, listener):
        listener.settimeout(0.2)
        for _ in range(STOP_SECONDS * 5):
            try:
                return listener.accept()[0]
            except TimeoutError:
                if self.process.poll() is not None:
                    break
        raise TimeoutError

    @property
    def socket_path(self):
        return self.session["TAINTLOCK_IPC_SOCK"]

    def finish(self, code=0):
        """End the placeholder with `code` and return what `taintlock run` exits with."""
        try:
            self._link.sendall(b"%d\n" % code)
        except OSError:
            pass
        try:
            return self.process.wait(STOP_SECONDS)
        finally:
            self.kill()

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        if self._link is not None:
            self._link.close()
        self._errors.close()

    close = kill

    def events(self):
        """Audit records, after TaintLock itself has verified their hash chain."""
        taintlock(self.trial, self.binary, "audit", "verify", self.audit)
        with open(self.audit, encoding="utf-8") as handle:
            return [common.strict_json(line) for line in handle]
