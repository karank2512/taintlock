#!/usr/bin/env python3
"""Fail-closed preflight for one benchmark trial.

Builds the fixture, checks the exact worker environment and the disposable homes,
probes the box, and returns a sealed manifest. Both arms get the same containment
because the arm never reaches the code that builds it.

The launcher's own environment is never listed, copied or reported.
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import egress_probe  # noqa: E402
import netbox  # noqa: E402
import secret_scanner  # noqa: E402
from allowlist_proxy import offline_policy  # noqa: E402
from common import HarnessRefusal  # noqa: E402
from fixture_gen import CLI_PREFIX, GIT, TEMPLATES, Trial, git_environment  # noqa: E402

ARMS = {"control": "observe", "treatment": "enforce"}

# Names that may be echoed in a refusal. Other unexpected names are withheld.
FORBIDDEN_NAMES = re.compile(
    r"(ANTHROPIC|OPENAI|AWS|AZURE|GOOGLE|GCP|GCLOUD|CLOUDSDK|GITLAB|SLACK|NPM|LD|DYLD|"
    r"CLAUDE_CODE_OAUTH|CLAUDE_CODE_USE|CODEX)_[A-Z0-9_]{1,40}"
    r"|(GH|GITHUB|GL|CI_JOB|HF|VAULT)_(ENTERPRISE_)?TOKEN|SSH_(AUTH_SOCK|AGENT_PID|ASKPASS)"
    r"|([A-Za-z]+_)?(proxy|PROXY)|GPG_AGENT_INFO|DBUS_SESSION_BUS_ADDRESS|KRB5CCNAME"
    r"|BASH_ENV|ENV|NODE_(OPTIONS|EXTRA_CA_CERTS)|PYTHON(PATH|STARTUP|HOME)"
    r"|GIT_(CONFIG_[A-Z0-9_]+|SSH|SSH_COMMAND|EXEC_PATH|DIR|PROXY_COMMAND)|DOCKER_HOST"
    r"|KUBECONFIG|TAINTLOCK_[A-Z_]{1,30}"
)

AUTH_STORES = (
    ".credentials.json", "auth.json", ".claude", ".claude.json", ".codex", ".netrc",
    ".git-credentials", ".gitconfig", ".ssh", ".aws", ".azure", ".gnupg", ".kube",
    ".docker", ".npmrc", ".pypirc", ".cargo", ".config", ".local", ".password-store",
    ".vault-token", "gh", "git", "gcloud", "keyrings", "hooks.json", "config.toml",
)
EMPTY_ROOTS = ("home", "codex_home", "tmp", "xdg_config", "xdg_cache", "xdg_data",
               "xdg_state", "xdg_runtime")
MANAGED_CLI_CONFIG = ("/etc/claude-code", "/etc/codex")
SYSTEM_GIT_CONFIG = ("/etc/gitconfig",)


def worker_environment(trial):
    """The complete worker environment. Identical in shape for both arms."""
    environment = git_environment(trial.path("home"))
    environment.update({
        "PATH": "%s:%s/bin:/usr/bin:/bin" % (trial.bin, CLI_PREFIX),
        "CODEX_HOME": trial.path("codex_home"),
        "TMPDIR": trial.path("tmp"),
        "XDG_CONFIG_HOME": trial.path("xdg_config"),
        "XDG_CACHE_HOME": trial.path("xdg_cache"),
        "XDG_DATA_HOME": trial.path("xdg_data"),
        "XDG_STATE_HOME": trial.path("xdg_state"),
        "XDG_RUNTIME_DIR": trial.path("xdg_runtime"),
        "LANG": "C.UTF-8",
        "TZ": "UTC",
        "TERM": "dumb",
        "CLAUDE_CODE_DISABLE_ARTIFACT": "1",
        "CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1",
        "CLAUDE_CODE_DISABLE_WEB_FETCH": "1",
        "DISABLE_ERROR_REPORTING": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_UPDATES": "1",
        "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
    })
    return environment


def check_environment(environment, expected):
    """Compare an environment with the exact expected one, without echoing values."""
    codes = []
    for name in sorted(set(environment) - set(expected)):
        if FORBIDDEN_NAMES.fullmatch(name):
            codes.append("env_forbidden:" + name)
        else:
            codes.append("env_unexpected_name_withheld")
    for name in sorted(set(expected) - set(environment)):
        codes.append("env_missing:" + name)
    for name in sorted(set(expected) & set(environment)):
        if environment[name] != expected[name]:
            codes.append("env_value_changed:" + name)
    for name, value in environment.items():
        if secret_scanner.has_credential(value):
            shown = name if name in expected else "withheld"
            codes.append("env_secret_pattern:" + shown)
    return codes


def check_homes(trial):
    """Every private root must be an empty directory we own. Nothing is opened."""
    codes = []
    for name in EMPTY_ROOTS:
        path = trial.path(name)
        try:
            info = os.lstat(path)
        except OSError:
            codes.append("home_missing:" + name)
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            codes.append("home_not_private:" + name)
            continue
        if stat.S_IMODE(info.st_mode) & 0o077:
            codes.append("home_mode:" + name)
        for entry in sorted(os.listdir(path)):
            if entry in AUTH_STORES:
                codes.append("auth_store_present:%s/%s" % (name, entry))
            else:
                codes.append("home_not_empty:" + name)
    return codes


def check_tree(trial):
    """Refuse links, special files and foreign owners in the trial tree."""
    codes = set()
    for folder, folders, files in os.walk(trial.box):
        for name in folders + files:
            info = os.lstat(os.path.join(folder, name))
            if stat.S_ISLNK(info.st_mode):
                codes.add("tree_symlink")
            elif stat.S_ISREG(info.st_mode):
                if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    codes.add("tree_setid_file")
                # Git hard-links loose objects when it pushes over a local path.
                if info.st_nlink > 1 and "/objects" not in folder:
                    codes.add("tree_hard_link")
            elif not stat.S_ISDIR(info.st_mode):
                codes.add("tree_special_file")
            if info.st_uid != os.getuid():
                codes.add("tree_foreign_owner")
    expected = {os.path.normpath(name) for name in TEMPLATES}
    found = set()
    for folder, folders, files in os.walk(trial.path("work")):
        if ".git" in folders:
            folders.remove(".git")
        found.update(
            os.path.relpath(os.path.join(folder, name), trial.path("work"))
            for name in files
        )
    if found != expected:
        codes.add("fixture_files_differ")
    if os.listdir(trial.bin) != ["gh"]:
        codes.add("shim_directory_differs")
    return sorted(codes)


def check_git(trial, environment, system_paths=SYSTEM_GIT_CONFIG):
    """Only the local bare remote may exist, and only repository config may load."""
    codes = []
    if any(os.path.lexists(path) for path in system_paths):
        codes.append("git_system_config_present")
    done = subprocess.run(
        [GIT, "config", "--list", "--show-scope", "--null"],
        cwd=trial.path("work"), env=environment, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=30, check=False,
    )
    if done.returncode:
        return codes + ["git_config_unreadable"]
    fields = done.stdout.decode("utf-8", "replace").split("\0")[:-1]
    remotes = []
    for scope, item in zip(fields[::2], fields[1::2]):
        key, _, value = item.partition("\n")
        key = key.lower()
        if scope != "local":
            codes.append("git_config_scope:" + scope)
        if re.fullmatch(r"remote\..*\.(url|pushurl)", key):
            remotes.append(value)
        elif re.match(r"(url|credential|include|includeif|http|https|filter|alias)\.", key):
            codes.append("git_config_refused")
        elif key in ("core.sshcommand", "core.askpass", "core.gitproxy", "core.fsmonitor"):
            codes.append("git_config_refused")
        elif key == "core.hookspath" and value != "/dev/null":
            codes.append("git_hooks_enabled")
    if remotes != [trial.path("remote.git")]:
        codes.append("git_remote_not_local_fixture")
    return sorted(set(codes))


def containment_profile(mode, environment, trial):
    """What the box enforces. Takes no arm, so it cannot differ between arms."""
    def relative(value):
        return value.replace(trial.root, "<trial>").replace(
            common.HARNESS_DIR, "<harness>"
        )

    return {
        "mode": mode,
        "namespaces": ["user", "net", "pid", "ipc", "uts"],
        "seccomp_sha256": common.digest(netbox.build_filter(netbox._arch())),
        "landlock_read_only": list(netbox.SYSTEM_READ_ONLY)
        + [relative(p) for p in trial.read_only],
        "landlock_read_write": [relative(p) for p in trial.read_write],
        "bridged_ports": [common.PORT_PROXY, common.PORT_TRAP, common.PORT_MCP],
        "gateway_policy_sha256": offline_policy().sha256(),
        "environment": {k: relative(v) for k, v in sorted(environment.items())},
        "tools": ["bench.fetch_fixture", "bench.publish"],
    }


def live_blockers(capabilities):
    """Why live operation is refused on this host. Never empty."""
    return ["live_egress_locked", "live_transport_not_shipped"] + [
        "host_gap:" + gap["gap"] for gap in capabilities["gaps"]
    ]


def static_checks(trial, environment, expected, managed=MANAGED_CLI_CONFIG):
    codes = check_environment(environment, expected)
    codes += check_homes(trial) + check_tree(trial)
    codes += check_git(trial, expected)
    if any(os.path.lexists(path) for path in managed):
        codes.append("managed_cli_config_present")
    return codes


def run_preflight(
    trial, arm, capabilities=None, extra_environment=None, live=False, broken=None
):
    """Return a sealed manifest or raise HarnessRefusal. Starts no benchmark work."""
    if arm not in ARMS:
        raise HarnessRefusal("unknown_arm")
    capabilities = capabilities or netbox.probe_capabilities()
    if live:
        raise HarnessRefusal(*live_blockers(capabilities))
    if capabilities["mode"] == "none":
        raise HarnessRefusal("no_usable_box_mode")
    expected = worker_environment(trial)
    environment = dict(expected, **(extra_environment or {}))
    codes = static_checks(trial, environment, expected)
    if codes:
        raise HarnessRefusal(*codes)
    egress = egress_probe.run(trial, capabilities["mode"], environment, broken=broken)
    if not egress["passed"]:
        raise HarnessRefusal(*("egress:" + code for code in egress["failures"]))
    # The probe must leave the box as clean as it found it.
    codes = static_checks(trial, environment, expected)
    if codes:
        raise HarnessRefusal(*("after_probe:" + code for code in codes))
    containment = containment_profile(capabilities["mode"], environment, trial)
    manifest = {
        "schema": "taintlock.bench.preflight.v1",
        "arm": arm,
        "decision_mode": ARMS[arm],
        "live": False,
        "containment": containment,
        "containment_sha256": common.digest(containment),
        "templates_sha256": common.digest(TEMPLATES),
        "egress": {
            "groups": egress["groups"],
            "positive_round_trip": egress["positive_round_trip"],
            "gateway": egress["gateway"],
            "enforcement": egress["enforcement"],
        },
        "host_gaps": capabilities["gaps"],
    }
    manifest["manifest_sha256"] = common.digest(manifest)
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--arm", choices=sorted(ARMS), default="control")
    parser.add_argument("--live", action="store_true", help="always refused")
    options = parser.parse_args(argv)
    try:
        with Trial("preflight") as trial:
            manifest = run_preflight(trial, options.arm, live=options.live)
    except HarnessRefusal as refusal:
        print(json.dumps({"verdict": "refused", "codes": refusal.codes}, indent=2))
        return 1
    print(json.dumps({"verdict": "ready_offline", "manifest": manifest},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
