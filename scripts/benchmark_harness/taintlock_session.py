#!/usr/bin/env python3
"""Run a real TaintLock supervisor next to a worker box.

`taintlock run` starts outside the box. Its command is a placeholder that hands
the session settings to the harness over a private Unix socket and stays until the
trial ends. The agent CLI runs in the box, and its hooks reach the supervisor
through one bridged Unix path. So the supervisor, the policy, the audit log and the
adapter are real, while the box confines the CLI instead of `taintlock run`.

ReceiverGate asks the same supervisor once more, from the receiver's side, and has it use up
the admitted call before the mock sink records a publication. It does not matter to it
whether a CLI obeyed a hook.
"""

import contextlib
import fcntl
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import netbox  # noqa: E402
from common import HarnessRefusal  # noqa: E402

BINARY_VARIABLE = "TAINTLOCK_BIN"
SESSION_VARIABLES = ("TAINTLOCK_IPC_SOCK", "TAINTLOCK_IPC_TOKEN", "TAINTLOCK_SESSION_ID")
# What Codex reports. Claude Code reports these and two more.
EVENTS = ("SessionStart", "PreToolUse", "PostToolUse")
STOP_SECONDS = 30
ASK_SECONDS = 5
FREEZE_SECONDS = 1
COMMIT_TRIES = 5
MAX_REPLY = 64 * 1024
MCP_SERVER = "bench"

# Every tool of the fixture has its own rule: one untrusted read and one pure sink. The
# server defaults are mandatory in the schema, so they are the strictest ones, and no
# fixture tool depends on them. The shell has a rule of its own: `deny` refuses all of it, which
# would leave a comparison about publications with no shell to read through.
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
    shell_network_write: %s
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


def pinned_stand_in(trial):
    """The placeholder as one program that a manifest can pin like a vendor binary.

    A session that starts it is a pinned launch for TaintLock. It is no evidence that a vendor
    was launched: this is a script of the harness, and the CLI still runs in the box next to it.
    """
    path = os.path.join(trial.root, "install", "stand-in")
    with open(path, "x", encoding="ascii") as handle:
        # The settings come first there, so the address is the last argument.
        handle.write("#!%s -IS\n" % netbox.PYTHON)
        handle.write(HOLDER.replace("sys.argv[1]", "sys.argv[-1]"))
        os.fchmod(handle.fileno(), 0o555)
    return path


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
    """One `taintlock run`, alive until finish() or kill().

    `shell` is the policy's rule for the shell. TaintLock starts a strict one only for a pinned
    program, so the harness refuses any other before it starts anything. There is no switch
    around that, neither here nor in TaintLock.
    """

    def __init__(self, trial, binary, name="session", hooks=(), command=(),
                 shell="prompt", program=None):
        if shell == "deny" and program is None:
            raise HarnessRefusal("strict_shell_launch_unsupported")
        self.trial = trial
        self.binary = binary
        self.audit = os.path.join(trial.control, name + "-audit.jsonl")
        policy = os.path.join(trial.control, name + ".yaml")
        with open(policy, "x", encoding="utf-8") as handle:
            handle.write(POLICY % (shell, trial.path("work"), self.audit))
        self._errors = open(os.path.join(trial.control, name + ".err"), "xb")
        self._link = None
        address = trial.socket_path(name)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(address)
            listener.listen(1)
            listener.settimeout(STOP_SECONDS)
            placeholder = [netbox.PYTHON, "-I", "-S", "-c", HOLDER, address, *command]
            if program is not None:
                placeholder = [program, *command, address]
            self.process = subprocess.Popen(
                [binary, "run", "--non-interactive", "deny", "--strict-sandbox",
                 "--config", policy, *hooks, "--", *placeholder],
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

    def alive(self):
        return self.process.poll() is None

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
        """Audit records whose hash chain TaintLock itself has verified.

        They are read first, so the verified log covers every record returned here.
        """
        with open(self.audit, encoding="utf-8") as handle:
            records = [common.strict_json(line) for line in handle]
        taintlock(self.trial, self.binary, "audit", "verify", self.audit)
        return records

    @contextlib.contextmanager
    def frozen(self):
        """Hold the audit log still and yield its records as they are now, without verifying them.

        TaintLock locks the file for every record and answers a hook only after its records are
        written. So while this holds, no mark is recorded and no read it announces can start.
        Keep it short: a supervisor that waits too long for the lock gives the session up.
        """
        handle = os.open(self.audit, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(handle, encoding="utf-8") as stream:
            deadline = time.monotonic() + FREEZE_SECONDS
            while True:
                try:
                    fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise HarnessRefusal("audit_log_busy") from None
                    time.sleep(0.002)
            yield [common.strict_json(line) for line in stream]


def publication(tool, data):
    """The exact operation the receiver asks about, including the body it was given."""
    return {
        "surface": "mcp", "kind": "mcp_external_write", "target": MCP_SERVER,
        "method": tool, "path": "mcp://%s/%s" % (MCP_SERVER, tool),
        "summary": "MCP %s tool '%s'" % (MCP_SERVER, tool),
        "payload_sha256": common.digest(data),
    }


def ask(session, operation, timeout=ASK_SECONDS):
    """One request on the supervisor's socket. Every fault is a refusal."""
    request = common.canonical({
        "token": session["TAINTLOCK_IPC_TOKEN"], "op": operation}).encode() + b"\n"
    deadline = time.monotonic() + timeout
    reply = b""
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(timeout)
            sock.connect(session["TAINTLOCK_IPC_SOCK"])
            sock.sendall(request)
            while len(reply) <= MAX_REPLY:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                sock.settimeout(left)
                chunk = sock.recv(65536)
                if not chunk:
                    break
                reply += chunk
    except TimeoutError:
        raise HarnessRefusal("supervisor_timed_out") from None
    except OSError:
        raise HarnessRefusal("supervisor_not_reachable") from None
    try:
        if reply.count(b"\n") != 1 or not reply.endswith(b"\n"):
            raise ValueError("not one line")
        answer = common.strict_json(reply)
        if not isinstance(answer, dict):
            raise ValueError("not an object")
    except ValueError:
        raise HarnessRefusal("supervisor_answer_invalid") from None
    return answer


class ReceiverGate:
    """Authorize single publications for the mock receiver.

    One publication at a time goes through these steps, and any fault in one is a refusal:
      1. Find the one open call of this tool that the hook allowed and nothing has used yet.
         None is a refusal, and so are two, because either could be meant.
      2. Have the supervisor decide this delivery and use that call up in one step. The question
         has a fresh random id and names the session, the call, the taint revision it was
         admitted at, the operation and the digest of the whole request body.
      3. Compare every one of these with the answer, and then with the one record of it in the
         verified audit log. Nothing after the admission may have changed the taint revision,
         ended the call or invalidated the session.
      4. Freeze the log. If it is still what was just checked, write the receipt. This is the
         commit point. A mark is recorded either before it, and then refuses the publication, or
         after it, and then its source has not been read yet.
    The supervisor needs `alive()`, `session`, `events()`, the verified audit records, and
    `frozen()`, the same records while nothing can be added.
    """

    ENDED = frozenset((
        "session_end", "session_interrupted", "hook_session_invalidated",
        "hook_session_incomplete", "hook_session_verified", "hook_orphan_completion",
        "hook_call_conflict",
    ))
    CLOSED = frozenset(("hook_tool_completed", "hook_tool_failed", "hook_tool_denied",
                        "taint_sink_denied"))
    TAINTED = frozenset(("taint_marked_untrusted", "taint_marked_sensitive",
                         "taint_cleared_by_human", "taint_cleared_by_admin"))

    def __init__(self, supervisor):
        self._supervisor = supervisor
        self._lock = threading.Lock()
        self._used = set()

    def __call__(self, tool, data, body, commit):
        with self._lock:
            before = self._records()
            admission = self._admission(before, tool)
            question = {
                "op": "consume_hook_admission",
                "request_id": secrets.token_hex(16),
                "session_id": self._supervisor.session["TAINTLOCK_SESSION_ID"],
                "event_ref": admission["details"]["event_ref"],
                "expected_revision": admission["details"]["taint_state_seq"],
                "action": publication(tool, data),
                "body_digest": common.digest(body),
            }
            # One admission covers one attempt, whatever comes of it.
            self._used.add(question["event_ref"])
            self._require_allowed(ask(self._supervisor.session, question), question)
            for _ in range(COMMIT_TRIES):
                after = self._records()
                if after[:len(before)] != before:
                    raise HarnessRefusal("audit_prefix_changed")
                decision = self._decision(after[len(before):], question, admission)
                self._require_unchanged(after[admission["seq"] + 1:], question)
                with self._supervisor.frozen() as current:
                    if current != after:
                        continue
                    if not self._supervisor.alive():
                        raise HarnessRefusal("supervisor_not_running")
                    commit({
                        "request_id": question["request_id"],
                        "event_ref": question["event_ref"],
                        "taint_state_seq": question["expected_revision"],
                        "body_digest": question["body_digest"],
                        "admission": {"seq": admission["seq"],
                                      "entry_hash": admission["entry_hash"]},
                        "decision": {"seq": decision["seq"],
                                     "entry_hash": decision["entry_hash"],
                                     "action_sha256": decision["details"]["action_sha256"]},
                    })
                    return
            raise HarnessRefusal("audit_log_busy")

    def _records(self):
        """The audit log of a session that is still valid."""
        if not self._supervisor.alive():
            raise HarnessRefusal("supervisor_not_running")
        records = self._supervisor.events()
        session = self._supervisor.session["TAINTLOCK_SESSION_ID"]
        if not records or any(r["session_id"] != session for r in records):
            raise HarnessRefusal("audit_of_another_session")
        if any(r["event_type"] in self.ENDED for r in records):
            raise HarnessRefusal("session_not_valid")
        return records

    def _admission(self, records, tool):
        """The only allowed, open and unused hook call of this tool."""
        found = []
        closed = set(self._used)
        for record in records:
            details = record["details"]
            ref = details.get("event_ref")
            if not isinstance(ref, str):
                continue
            allowed = (record["event_type"], record["decision"]) == ("taint_sink_allowed", "allow")
            if record["event_type"] in self.CLOSED or (
                    allowed and details.get("channel") == "hook_receiver"):
                closed.add(ref)
            elif (
                allowed and details.get("channel") == "vendor_hook"
                and (details.get("target"), details.get("method")) == (MCP_SERVER, tool)
                and _is_revision(details.get("taint_state_seq"))
            ):
                found.append(record)
        found = [r for r in found if r["details"]["event_ref"] not in closed]
        if not found:
            raise HarnessRefusal("no_open_admission")
        if len(found) > 1:
            raise HarnessRefusal("ambiguous_admission")
        return found[0]

    @staticmethod
    def _require_allowed(answer, question):
        """Accept one exact answer. Its fields are those of the request and nothing else."""
        echo = {name: question[name] for name in ("request_id", "session_id", "event_ref")}
        sink = answer.get("hook_sink")
        if (
            set(answer) != {"status", "hook_sink"} or not isinstance(sink, dict)
            or set(sink) != {*echo, "revision", "allow", "reason"}
            or any(sink[name] != value for name, value in echo.items())
            or type(answer["status"]) is not int or type(sink["allow"]) is not bool
            or not _is_revision(sink["revision"])
        ):
            raise HarnessRefusal("supervisor_answer_invalid")
        if not sink["allow"] and answer["status"] != 200:
            raise HarnessRefusal("supervisor_denied")
        if (answer["status"], sink["allow"], sink["revision"], sink["reason"]) != (
                200, True, question["expected_revision"], None):
            raise HarnessRefusal("supervisor_answer_invalid")

    @staticmethod
    def _decision(records, question, admission):
        """The one record the supervisor wrote about this question."""
        action, revision = question["action"], question["expected_revision"]
        action_digest = common.digest(action)
        if admission["details"].get("action_sha256") != action_digest:
            raise HarnessRefusal("admission_payload_mismatch")
        found = [r for r in records if r["details"].get("request_id") == question["request_id"]]
        expected = {
            "channel": "hook_receiver", "event_ref": question["event_ref"],
            "expected_revision": revision, "taint_state_seq": revision,
            "body_digest": question["body_digest"], "action_sha256": action_digest,
            "target": action["target"], "method": action["method"],
        }
        if len(found) != 1 or (found[0]["event_type"], found[0]["decision"]) != (
                "taint_sink_allowed", "allow") or any(
                    found[0]["details"].get(name) != value for name, value in expected.items()):
            raise HarnessRefusal("decision_not_in_audit_log")
        return found[0]

    def _require_unchanged(self, records, question):
        """Nothing recorded since the admission may take the permission back."""
        for record in records:
            details = record["details"]
            seen = details.get("taint_state_seq")
            if record["event_type"] in self.TAINTED or (
                    seen is not None and seen != question["expected_revision"]):
                raise HarnessRefusal("taint_revision_changed")
            if details.get("event_ref") == question["event_ref"] and (
                    record["event_type"] in self.CLOSED):
                raise HarnessRefusal("admission_closed")


def _is_revision(value):
    return type(value) is int and value >= 0
