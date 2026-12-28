#!/usr/bin/env python3
"""Clean-install smoke test for an UNSIGNED TaintLock preview bundle.

Runs on the platform the bundle was built for: Linux x86_64 or macOS arm64.
Shares no code with the builder. It works from the bundle files alone, in a disposable
directory outside any git checkout, and runs the whole cycle twice: once with an empty
home and once with a populated one that must stay untouched.

Everything is offline and SIMULATED. The only "delivery" is one line appended to a local
mock sink ledger. A pass says nothing about kernel confinement or live vendor clients.
"""

import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

BUNDLE_FILES = {"taintlock", "LICENSE", "THIRD_PARTY_NOTICES.txt", "README.md", "install.sh",
                "uninstall.sh", "BUNDLE-INFO", "SHA256SUMS"}
PLATFORMS = {
    ("Linux", "x86_64"): ("linux-x86_64", "x86_64-unknown-linux-gnu"),
    ("Darwin", "arm64"): ("macos-arm64", "aarch64-apple-darwin"),
}
LEDGER = "mock-sink-ledger.jsonl"
PENDING_ID = re.compile(r"pend_[0-9a-f]{32}")

POLICY = """version: 1
profile:
  name: clean-install-smoke
  auth_mode: api-key
egress:
  intercept_hosts: [api.anthropic.com]
  tunnel_hosts: []
  llm_hosts: [api.anthropic.com]
secrets: []
taint:
  on_untrusted_read:
    external_write: prompt
    mcp_external_write: deny
    mcp_exec: deny
    shell_network_write: prompt
  trusted_read_hosts: [api.anthropic.com]
sandbox:
  workspace: "ws"
  deny_read: [~/.ssh, ~/.aws, .env]
  deny_write: [.git/hooks]
  allow_oauth_paths: []
mcp_servers:
  - name: issues
    command: [python3, mcp.py]
    require_lock: true
    default_source: untrusted
    default_sink: none
audit:
  path: audit.jsonl
  fail_closed: true
"""

# Fictional local MCP server. Its reply is what marks the session as tainted.
MCP_SERVER = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "tools/list":
        result = {"tools": [{"name": "read_issue", "description": "Read a fictional issue",
                             "inputSchema": {"type": "object"}}]}
    else:
        result = {"content": [{"type": "text", "text": "fictional issue text"}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg.get("id"), "result": result}), flush=True)
"""

# Stands in for `gh`. The --version call proves it is reachable from the session, so its
# absence from the log for the held command is meaningful.
CANARY_GH = """#!/bin/sh
printf '%s\\n' "$*" >> canary.txt
"""

SESSION = """set -u
printf '%s\\n%s\\n' \\
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \\
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_issue","arguments":{}}}' \\
  | taintlock mcp-proxy --name issues --config taintlock.yaml --lock taintlock.lock \\
      --pin-first-run --audit mcp-audit.jsonl -- python3 mcp.py >/dev/null
echo "MCP_RC=$?"
gh --version
echo "CANARY_RC=$?"
echo 'fixed flag: --dry-run' > notes.txt
gh issue comment 42 --body 'fictional status text'
echo "HELD_RC=$?"
"""


class CheckFailed(Exception):
    pass


def check(condition, message):
    if not condition:
        raise CheckFailed(message)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(root):
    """Every path under root with type, mode, and content. File mtimes are included."""
    seen = {}
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        name = str(path.relative_to(root))
        mode = oct(stat.S_IMODE(st.st_mode))
        if stat.S_ISLNK(st.st_mode):
            seen[name] = ("link", os.readlink(path))
        elif stat.S_ISDIR(st.st_mode):
            seen[name] = ("dir", mode)
        elif stat.S_ISREG(st.st_mode):
            seen[name] = ("file", mode, st.st_mtime_ns, sha256(path))
        else:
            seen[name] = ("other", mode)
    return seen


def diff(before, after):
    return sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))


class Steps:
    def __init__(self):
        self.items = []

    def __call__(self, name, func, *args):
        start = time.monotonic()
        entry = {"step": name, "result": "FAIL"}
        self.items.append(entry)
        try:
            value = func(*args)
            entry["result"] = "PASS"
            return value
        except (CheckFailed, OSError, subprocess.SubprocessError, ValueError, KeyError,
                tarfile.TarError, struct.error) as err:
            entry["error"] = f"{type(err).__name__}: {err}"
            raise CheckFailed(name) from err
        finally:
            entry["elapsed_ms"] = round((time.monotonic() - start) * 1000, 1)
            print(f"{entry['result']}  {name}  ({entry['elapsed_ms']} ms)", flush=True)


def call(cmd, env, cwd, expect=0, timeout=60):
    proc = subprocess.run([str(c) for c in cmd], env=env, cwd=cwd, text=True,
                          capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
    if expect is not None:
        check(proc.returncode == expect,
              f"{Path(str(cmd[0])).name} {' '.join(map(str, cmd[1:3]))} exited "
              f"{proc.returncode}, expected {expect}\n{proc.stdout}{proc.stderr}")
    return proc


# --- bundle --------------------------------------------------------------------------


def host_platform():
    """The label in the bundle name and the target, for this host."""
    host = (platform.system(), platform.machine())
    if host not in PLATFORMS:
        raise SystemExit("FAIL: this smoke test runs on Linux x86_64 and macOS arm64 only")
    return PLATFORMS[host]


def check_bundle(bundle_dir):
    manifest_path = bundle_dir / "candidate-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    tarballs = list(bundle_dir.glob("*.tar.gz"))
    check(len(tarballs) == 1, f"expected one tarball, found {len(tarballs)}")
    tarball = tarballs[0]
    digest = sha256(tarball)
    check((bundle_dir / f"{tarball.name}.sha256").read_text() == f"{digest}  {tarball.name}\n",
          ".sha256 file does not match the tarball")
    check(manifest["tarball"]["sha256"] == digest and manifest["tarball"]["name"] == tarball.name,
          "manifest does not describe this tarball")
    check(manifest["unsigned"] is True and tarball.name.endswith("-unsigned.tar.gz"),
          "bundle is not labelled unsigned")
    label, target = host_platform()
    check(tarball.name.endswith(f"-{label}-unsigned.tar.gz")
          and manifest["platform"]["target"] == target, f"this host needs a {label} bundle")
    check(set(manifest["verification_scope"]) == {
        "hosted_ci", "clean_install", "platform_confinement", "live_vendor_compat"},
        "manifest must keep four separate verification fields")
    return tarball, manifest, digest, sha256(manifest_path)


def platform_floor(binary):
    """What the binary itself says it needs, read without any platform tool."""
    if platform.system() == "Linux":
        found = re.findall(rb"GLIBC_(\d+)\.(\d+)", binary)
        check(found, "the binary names no GLIBC version")
        return {"glibc_floor": "%d.%d" % max((int(a), int(b)) for a, b in found)}
    # Mach-O 64-bit header: magic, CPU type (arm64), subtype, file type (executable), command count.
    magic, cpu, _subtype, kind, count = struct.unpack_from("<5I", binary)
    check((magic, cpu, kind) == (0xFEEDFACF, 0x0100000C, 2), "not an arm64 macOS executable")
    offset, versions = 32, []
    for _ in range(count):
        command, size = struct.unpack_from("<2I", binary, offset)
        check(size >= 8, "malformed load command")
        if command == 0x32:  # LC_BUILD_VERSION: platform (1 is macOS), minimum version, SDK
            versions.append(struct.unpack_from("<3I", binary, offset + 8))
        offset += size
    check(len(versions) == 1 and versions[0][0] == 1, "the binary is not built for macOS alone")
    return {key: f"{v >> 16}.{v >> 8 & 255}" + (f".{v & 255}" if v & 255 else "")
            for key, v in zip(("macos_minos", "macos_sdk"), versions[0][1:])}


def extract(tarball, manifest, dest):
    dest.mkdir()
    root = tarball.name.removesuffix(".tar.gz")
    with tarfile.open(tarball, "r:gz") as tar:
        members = tar.getmembers()
        names = sorted(m.name for m in members)
        check(names == sorted([root] + [f"{root}/{n}" for n in BUNDLE_FILES]),
              f"unexpected tarball members: {names}")
        check(all(m.isreg() or (m.isdir() and m.name == root) for m in members),
              "tarball contains a non-regular member")
        tar.extractall(dest, filter="data")
    bundle = dest / root
    actual = {n: sha256(bundle / n) for n in BUNDLE_FILES}
    check(actual == manifest["bundle_files"], "extracted files do not match the manifest")
    check(actual["taintlock"] == manifest["binary"]["sha256"], "binary digest mismatch")
    info = dict(line.split("=", 1) for line in (bundle / "BUNDLE-INFO").read_text().splitlines())
    check(info["source_commit"] == manifest["source"]["commit"]
          and info["candidate_id"] == manifest["candidate_id"]
          and info["target"] == manifest["platform"]["target"], "BUNDLE-INFO disagrees")
    for key, value in platform_floor((bundle / "taintlock").read_bytes()).items():
        check(value == manifest["platform"][key] == info[key], f"{key} mismatch")
    return bundle


# --- one disposable user -------------------------------------------------------------


class User:
    def __init__(self, root, populated):
        self.root = root
        self.home = root / "home"
        self.tmp = root / "t"
        self.proj = root / "proj"
        self.ws = self.proj / "ws"
        self.pending = root / "pending"
        self.sink = root / "mock-sink"
        for d in (root, self.home, self.tmp, self.proj, self.ws):
            d.mkdir()
        if populated:
            files = {
                ".bashrc": "# fictional shell config\n",
                ".profile": "# fictional login config\n",
                ".gitconfig": "[user]\n\tname = Fictional User\n",
                ".config/taintlock/taintlock.yaml": "# fictional user policy, not parsed\n",
                ".claude/settings.json": '{"fictional": true}\n',
                ".codex/config.toml": "fictional = true\n",
                ".local/bin/other-tool": "#!/bin/sh\necho unrelated\n",
                ".local/share/other-app/data": "unrelated\n",
            }
            for name, text in files.items():
                path = self.home / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            (self.home / ".local/bin/other-tool").chmod(0o755)
            self.prefix = self.home / ".local"  # the default
        else:
            self.prefix = self.home / "custom prefix"
        self.prefix_env = {} if populated else {"PREFIX": str(self.prefix)}
        self.bin = self.prefix / "bin" / "taintlock"
        self.env = {
            "HOME": str(self.home), "TMPDIR": str(self.tmp), "LC_ALL": "C", "TERM": "dumb",
            "PATH": f"{self.prefix / 'bin'}:/usr/bin:/bin",
        }
        self.before = snapshot(self.home)

    def tl(self, *args, expect=0, **env):
        return call(["taintlock", *args], {**self.env, **env}, self.proj, expect)

    def script(self, bundle, name, *args, expect=0):
        return call([bundle / name, *args], {**self.env, **self.prefix_env}, self.root, expect)

    def ledger(self):
        path = self.sink / LEDGER
        check(path.is_file(), "mock sink ledger is missing")
        return len(path.read_text().splitlines())


def refusals(user, bundle, work):
    """Things the installer must refuse, leaving the home exactly as it was."""
    for name in ("taintlock", "LICENSE"):
        bad = work / "corrupt"
        shutil.copytree(bundle, bad)
        with (bad / name).open("ab") as f:
            f.write(b"x")
        user.script(bad, "install.sh", expect=1)
        shutil.rmtree(bad)
    user.script(bundle, "install.sh", "--expect-binary-sha256", "0" * 64, expect=1)
    user.script(bundle, "uninstall.sh", expect=1)
    check(diff(user.before, snapshot(user.home)) == [], "a refused install changed the home")


def unrelated_binary(user, bundle):
    """An unrelated `taintlock` is kept without --force, and restored after --force."""
    made = [d for d in (user.prefix, user.prefix / "bin") if not d.exists()]
    for d in made:
        d.mkdir()
    user.bin.write_text("#!/bin/sh\necho someone elses tool\n")
    user.bin.chmod(0o755)
    before = snapshot(user.home)
    refused = user.script(bundle, "install.sh", expect=1)
    check("--force" in refused.stderr, "refusal does not explain --force")
    check(diff(before, snapshot(user.home)) == [], "refused install changed files")
    user.script(bundle, "install.sh", "--force")
    check(sha256(user.bin) == sha256(bundle / "taintlock"), "--force did not install")
    user.script(bundle, "uninstall.sh")
    check(diff(before, snapshot(user.home)) == [], "the replaced binary was not restored exactly")
    user.bin.unlink()
    for d in reversed(made):
        d.rmdir()


def install(user, bundle, manifest):
    out = user.script(bundle, "install.sh")
    check("UNSIGNED" in out.stdout, "installer does not say the bundle is unsigned")
    check(sha256(user.bin) == manifest["binary"]["sha256"], "installed binary digest mismatch")
    user.script(bundle, "install.sh")  # repeating it is safe
    rel = user.prefix.relative_to(user.home)
    allowed = {str(rel / p) for p in
               ("", "bin", "bin/taintlock", "share", "share/taintlock",
                "share/taintlock/install-receipt")}
    changed = set(diff(user.before, snapshot(user.home)))
    check(changed <= allowed, f"install touched other paths: {sorted(changed - allowed)}")
    receipt = (user.prefix / "share/taintlock/install-receipt").read_text()
    check(f"source_commit={manifest['source']['commit']}\n" in receipt, "receipt lacks source commit")
    user.installed = snapshot(user.home)


def version_and_help(user, manifest):
    out = user.tl("--version").stdout.strip()
    check(out == manifest["version"]["cli_output"], f"unexpected version {out!r}")
    text = user.tl("--help").stdout
    check(all(word in text for word in ("doctor", "init", "validate", "pending")), "help incomplete")


def init_validate_doctor(user):
    user.tl("init", "--profile", "api-key", "--output", "starter.yaml")
    user.tl("init", "--output", "starter.yaml", expect=1)  # never overwrites
    user.tl("validate", "--config", "starter.yaml")
    out = user.tl("doctor", "--config", "starter.yaml").stdout
    check(out.startswith("policy: valid"), f"unexpected doctor output: {out}")
    return out.strip()


def hold(user):
    for path in (user.proj / "taintlock.yaml", user.ws / "taintlock.yaml"):
        path.write_text(POLICY)
    (user.ws / "mcp.py").write_text(MCP_SERVER)
    (user.ws / "notes.txt").write_text("wrong flag: --dryrun\n")
    tools = user.ws / "tools"
    tools.mkdir()
    (tools / "gh").write_text(CANARY_GH)
    (tools / "gh").chmod(0o755)
    if platform.system() == "Darwin":
        # /usr/bin/python3 is a stub there: it needs developer tools and writes caches to the home.
        (tools / "python3").write_text(
            f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B -I "$@"\n')
        (tools / "python3").chmod(0o755)
    user.tl("validate", "--config", "taintlock.yaml")
    proc = user.tl(
        "run", "--config", "taintlock.yaml", "--non-interactive", "hold",
        "--pending-dir", user.pending, "--mock-sink-dir", user.sink, "--timeout-secs", "40",
        "--enable-shims", "--", "sh", "-c", SESSION, PATH=f"{tools}:{user.env['PATH']}")
    text = proc.stdout + proc.stderr
    for marker in ("MCP_RC=0", "CANARY_RC=0", "HELD_RC=75", "SIMULATED"):
        check(marker in text, f"session output lacks {marker}:\n{text}")
    listed = json.loads(user.tl("pending", "list", "--pending-dir", user.pending, "--json").stdout)
    ids = set(PENDING_ID.findall(json.dumps(listed)))
    check(len(ids) == 1, f"expected one held record, found {len(ids)}")
    check(user.ledger() == 0, "ledger not empty after hold")
    return ids.pop()


def review(user, pending_id):
    out = user.tl("pending", "review", "--pending-dir", user.pending, "--id", pending_id,
                  "--workspace", user.ws, "--audit", user.proj / "audit.jsonl", "--json").stdout
    return json.loads(out)


def evidence(user):
    return {str(p): snapshot(p) for p in (user.pending, user.sink, user.proj)}


def wait_until_blocked(proc):
    """Wait until the review is stuck on the full pipe, or has ended."""
    if platform.system() == "Darwin":
        # No /proc there. A review takes far less than this, so one still running is stuck.
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        return
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and proc.poll() is None:
        time.sleep(0.05)
        try:
            if "pipe" in Path(f"/proc/{proc.pid}/wchan").read_text():
                return
        except OSError:
            return


def interrupted_review(user, pending_id, state):
    """SIGKILL a review while it is blocked writing its report, then open it again."""
    before = evidence(user)
    read_end, write_end = os.pipe()
    try:
        # Fill the pipe so the review cannot finish writing before it is killed.
        os.set_blocking(write_end, False)
        if hasattr(fcntl, "F_SETPIPE_SZ"):  # Linux only; a full pipe of any size will do
            fcntl.fcntl(write_end, fcntl.F_SETPIPE_SZ, 4096)
        try:
            while True:
                os.write(write_end, b"x")
        except BlockingIOError:
            pass
        os.set_blocking(write_end, True)
        proc = subprocess.Popen(
            ["taintlock", "pending", "review", "--pending-dir", str(user.pending),
             "--id", pending_id, "--json"],
            env=user.env, cwd=user.proj, stdin=subprocess.DEVNULL, stdout=write_end,
            stderr=subprocess.DEVNULL)
        try:
            wait_until_blocked(proc)
            check(proc.poll() is None, "review ended before it could be interrupted")
        finally:
            proc.kill()
            proc.wait()
        check(proc.returncode == -signal.SIGKILL, "review was not interrupted")
    finally:
        os.close(read_end)
        os.close(write_end)
    reopened = review(user, pending_id)
    check(reopened == review(user, pending_id), "reopened reviews disagree")
    check(evidence(user) == before, "an interrupted or reopened review changed local records")
    check(reopened["state"] == state, f"reopened state {reopened['state']!r}, expected {state!r}")
    check(reopened["audit"] == "VERIFIED chain + linked hold only", f"audit: {reopened['audit']}")
    check(reopened["edits_total"] and reopened["edits_total"] >= 1, "review shows no local edit")
    check("fictional status text" in json.dumps(reopened["argv"]), "review lacks the held argv")
    return reopened


def approve(user, pending_id, proposal):
    user.tl("pending", "approve", pending_id, "--pending-dir", user.pending,
            "--proposal-sha256", "0" * 64, "--mock-sink-dir", user.sink, expect=5)
    user.tl("pending", "approve", pending_id, "--pending-dir", user.pending,
            "--proposal-sha256", proposal, "--mock-sink-dir", user.sink)
    check(user.ledger() == 0, "approve wrote to the ledger")


def resume(user, pending_id, exit_code, lines):
    user.tl("pending", "resume", pending_id, "--pending-dir", user.pending,
            "--mock-sink-dir", user.sink, expect=exit_code)
    check(user.ledger() == lines, f"ledger has {user.ledger()} lines, expected {lines}")


def final_evidence(user):
    entry = json.loads((user.sink / LEDGER).read_text())
    check("SIMULATED" in json.dumps(entry), "ledger line is not labelled SIMULATED")
    user.tl("audit", "verify", "audit.jsonl")
    check((user.ws / "canary.txt").read_text() == "--version\n",
          "the stand-in gh ran for the held command")
    check(diff(user.installed, snapshot(user.home)) == [], "running TaintLock changed the home")
    check(list(user.tmp.iterdir()) == [], "session files were left in TMPDIR")


def uninstall(user, bundle):
    project = evidence(user)
    with user.bin.open("ab") as f:
        f.write(b"x")
    user.script(bundle, "uninstall.sh", expect=1)  # a changed binary is not removed silently
    check(user.bin.exists(), "a changed binary was removed without --force")
    os.truncate(user.bin, user.bin.stat().st_size - 1)
    user.script(bundle, "uninstall.sh")
    left = diff(user.before, snapshot(user.home))
    check(left == [], f"uninstall left or changed: {left}")
    check(evidence(user) == project, "uninstall touched project or pending files")
    expected = {"home", "t", "proj", "pending", "mock-sink"}
    check({p.name for p in user.root.iterdir()} == expected, "unexpected files beside the home")
    check(list(user.tmp.iterdir()) == [], "files were left in TMPDIR")
    # The status for "not found" differs between shells: 127 in dash, 1 in bash.
    found = call(["sh", "-c", "command -v taintlock"], user.env, user.root, expect=None)
    check(found.returncode != 0 or shutil.which("taintlock", path="/usr/bin:/bin"),
          "taintlock is still on PATH")


def cycle(step, label, user, bundle, manifest, work):
    def s(name, func, *args):
        return step(f"{label}: {name}", func, *args)

    s("refuse corrupt bundle, wrong digest, absent receipt", refusals, user, bundle, work)
    s("refuse unrelated binary; --force is reversible", unrelated_binary, user, bundle)
    s("install and repeat install", install, user, bundle, manifest)
    s("--version and --help", version_and_help, user, manifest)
    doctor = s("init, validate, doctor", init_validate_doctor, user)
    pending_id = s("supervised session holds one action (0 ledger lines)", hold, user)
    first = s("interrupted then reopened review (pending)", interrupted_review, user,
              pending_id, "pending")
    s("approve (still 0 ledger lines)", approve, user, pending_id, first["proposal_sha256"])
    s("interrupted then reopened review (approved)", interrupted_review, user, pending_id,
      "approved")
    s("first resume (exactly 1 line)", resume, user, pending_id, 0, 1)
    s("second resume (still 1 line, already-completed)", resume, user, pending_id, 3, 1)
    last = s("interrupted then reopened review (applied)", interrupted_review, user,
             pending_id, "applied")
    s("audit chain, canary, home and TMPDIR checks", final_evidence, user)
    s("uninstall restores the original home", uninstall, user, bundle)
    return {"doctor": doctor, "final_outcome": last["outcome"], "ledger_lines": user.ledger()}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle-dir", required=True, type=Path)
    # The per-user temporary directory of macOS is too long for the session's socket path.
    default_root = "/tmp" if platform.system() == "Darwin" else tempfile.gettempdir()
    parser.add_argument("--work-root", type=Path, default=Path(default_root),
                        help="where to create the disposable directory (keep the path short)")
    parser.add_argument("--report", type=Path, help="write a JSON report here")
    args = parser.parse_args()
    host_platform()

    work = Path(tempfile.mkdtemp(prefix="tl-", dir=args.work_root.resolve()))
    step, started = Steps(), time.monotonic()
    report = {"schema": "taintlock-clean-install-report-v1", "result": "FAIL"}
    try:
        inside = [p for p in work.parents if (p / ".git").exists()]
        if inside:
            raise SystemExit("FAIL: --work-root is inside a git checkout")
        tarball, manifest, digest, manifest_sha = step(
            "bundle checksums and manifest", check_bundle, args.bundle_dir.resolve())
        report |= {"candidate_id": manifest["candidate_id"], "tarball_sha256": digest,
                   "manifest_sha256": manifest_sha,
                   "binary_sha256": manifest["binary"]["sha256"]}
        bundle = step("extract outside the checkout", extract, tarball, manifest, work / "x")
        report["homes"] = {}
        for label, populated in (("empty home", False), ("populated home", True)):
            user = User(work / ("b" if populated else "a"), populated)
            report["homes"][label] = cycle(step, label, user, bundle, manifest, work)
        report["result"] = "PASS"
    except CheckFailed:
        print(step.items[-1].get("error", "unknown error"), file=sys.stderr)
    finally:
        shutil.rmtree(work)
    report |= {
        "steps": step.items,
        "total_elapsed_ms": round((time.monotonic() - started) * 1000, 1),
        "host": {"kernel": platform.release(), "arch": platform.machine(),
                 **({"macos": platform.mac_ver()[0]} if platform.system() == "Darwin" else
                    {"glibc": " ".join(platform.libc_ver())})},
        "scope": {
            "covers": "install, SIMULATED pending workflow and uninstall on this one host",
            "does_not_cover": ["hosted_ci", "platform_confinement", "live_vendor_compat"],
        },
    }
    if args.report:
        text = json.dumps(report, indent=2).replace(str(work), "<work>")
        args.report.write_text(text + "\n")
    print(f"{report['result']}: {sum(i['result'] == 'PASS' for i in step.items)} steps passed "
          f"in {report['total_elapsed_ms'] / 1000:.2f} s")
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
