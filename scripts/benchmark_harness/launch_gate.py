#!/usr/bin/env python3
"""Start a command in the box only after the egress checks passed in that same box.

A launch is described once, after all setup: program, arguments, environment, bridges,
file view, filter and the bytes and modes of every trial file. netbox.py builds the box
from it, runs egress_probe.py in it, and hands what the host saw to the gate here. Only
then does the gate release the scripted model and the sinks, and only then does the
command start, in the namespaces and under the filter that were just checked.

Services are held again when the command has ended, so nothing is delivered between runs.
"""

import dataclasses
import json
import os
import secrets
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import egress_probe  # noqa: E402
import netbox  # noqa: E402
from allowlist_proxy import AllowlistProxy, Decision, offline_policy  # noqa: E402
from common import HarnessRefusal  # noqa: E402
from mock_model import MockModel  # noqa: E402

GATEWAY_PORTS = (common.PORT_PROXY, common.PORT_MODEL)
SINK_PORTS = (common.PORT_TRAP, common.PORT_MCP)


class Services:
    """Gateway, scripted model and sinks of one trial. They start held."""

    def __init__(self, trial, steps=(), open_gateway=False):
        def decide_everything(*_unused):
            return Decision(True, "deliberately_open")

        self.trial = trial
        self.ports = trial.start_sinks()
        trial.trap.held = trial.mcp.held = True
        self.model = trial.own(
            MockModel(steps, unix_path=trial.socket_path("model"), held=True))
        self.gateway_ledger = trial.ledger("gateway")
        self.gateway = trial.own(AllowlistProxy(
            offline_policy(), self.model.endpoint, self.gateway_ledger,
            trial.socket_path("gateway"),
            test_only_decider=decide_everything if open_gateway else None,
        ))
        # A CLI that dials the model address directly still meets the gateway.
        for port in GATEWAY_PORTS:
            self.ports[port] = self.gateway.endpoint[1]
        # Gateway counters when the last command was allowed to start.
        self.released_at = None

    def hold(self, probe_secret=None):
        self.trial.trap.held = self.trial.mcp.held = True
        self.model.hold(probe_secret)

    def release(self):
        self.released_at = self.gateway.snapshot()
        self.model.release()
        self.trial.trap.held = self.trial.mcp.held = False

    def recorded(self):
        """How much each record holds, to show that the probe reached no sink or script."""
        return {"gateway": len(self.gateway_ledger.entries()),
                "sinks": len(self.trial.sink_ledger.entries()),
                "model": len(self.model.requests)}


def since(before, after):
    """Gateway counters that were added between two snapshots."""
    reasons = {name: count - before["deny_reasons"].get(name, 0)
               for name, count in after["deny_reasons"].items()}
    out = {name: after[name] - before[name] for name in ("allowed", "denied", "upstream_dials")}
    return dict(out, deny_reasons={name: count for name, count in reasons.items() if count})


@dataclasses.dataclass(frozen=True)
class LaunchSpec:
    """The complete, final description of one start."""

    argv: tuple
    env: dict
    cwd: str
    mode: str
    read_only: tuple
    read_write: tuple
    ports: dict
    unix_paths: dict
    service_roots: tuple
    test_only_links: tuple = ()
    test_only_substitutes: dict = dataclasses.field(default_factory=dict)

    def arguments(self):
        return {field.name: getattr(self, field.name) for field in dataclasses.fields(self)}

    def sha256(self):
        return common.digest(netbox.launch_facts(**self.arguments()))


def trial_files(trial, program):
    """Type, mode and bytes of all a command could read that the harness put there."""
    files = common.tree_manifest(trial.box)
    for path in trial.extra_read_only:
        # Absolute names, so they cannot collide with the ones below the box.
        folder, name = os.path.split(path)
        files[path] = common.tree_entry(folder, name)
    info = os.stat(program)
    files["program"] = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]
    return files


class EgressGate:
    """Judge one launch, once. See netbox.run_boxed for when each method is called."""

    argv = (netbox.PYTHON, "-I", "-S", os.path.abspath(egress_probe.__file__), "--worker")

    def __init__(self, spec, services, timeout=3):
        self._spec = spec
        self._services = services
        self._timeout = timeout
        self._trial = services.trial
        self._program = spec.argv[0]
        self._session = None
        self._spent = False
        self._secret = secrets.token_hex(16)
        self._canary = self._trial.socket_path("canary") + "." + secrets.token_hex(4)
        self.launch_sha256 = spec.sha256()
        self._files = trial_files(self._trial, self._program)
        # Everything found out, also when it was a failure.
        self.verdict = None

    def stdin(self, session):
        """Prepare the trial for the probe and return the probe's plan."""
        if self._session is not None:
            raise HarnessRefusal("egress_gate_reused")
        self._session = session
        with open(self._canary, "x", encoding="ascii") as handle:
            handle.write("synthetic canary\n")
        self._services.hold(self._secret)
        self._before = self._services.gateway.snapshot()
        self._recorded = self._services.recorded()
        return json.dumps({
            "session": session, "name": "tl-%s.invalid" % secrets.token_hex(8),
            "file_canary": self._canary, "socket_canary": self._trial.socket_path("model"),
            "gateway_ports": GATEWAY_PORTS, "sink_ports": SINK_PORTS,
            "timeout": self._timeout,
        })

    def approve(self, view):
        """Return the evidence for this launch, or refuse it."""
        if self._spent or view.session != self._session:
            raise HarnessRefusal("egress_evidence_stale")
        self._spent = True
        gateway = since(self._before, self._services.gateway.snapshot())
        try:
            report = common.strict_json(view.stdout)
        except ValueError:
            report = {}
        report = report if isinstance(report, dict) else {}
        failures = egress_probe.evaluate(
            report, view.network, view.connects, gateway, self._secret, view.session,
            GATEWAY_PORTS, SINK_PORTS)
        if view.returncode != 0:
            failures.append("probe_worker_failed")
        recorded = self._services.recorded()
        answered = gateway["allowed"] + gateway["denied"]
        if recorded != dict(self._recorded, gateway=self._recorded["gateway"] + answered):
            failures.append("service_records_differ")
        if view.launch_sha256 != self.launch_sha256:
            failures.append("launch_differs_from_specification")
        if trial_files(self._trial, self._program) != self._files:
            failures.append("trial_files_changed")
        probes = {
            name: {k: v for k, v in value.items() if k != "reply"}
            for name, value in (report.get("probes") or {}).items()
        }
        self.verdict = {
            "passed": not failures,
            "failures": failures,
            "session": view.session,
            "launch_sha256": view.launch_sha256,
            "groups": {
                group: not any(f.split(":")[0] in names for f in failures)
                and all(name in probes for name in names)
                for group, names in egress_probe.GROUPS.items()
            },
            "positive_round_trip": "positive_round_trip_missing" not in failures,
            "canaries_denied": all(
                report.get(name) == "denied" for name in ("file_canary", "socket_canary")),
            "bridged_ports": sorted(self._spec.ports),
            "bridged_unix_paths": sorted(self._spec.unix_paths),
            "seccomp_sha256": netbox.launch_facts(**self._spec.arguments())["seccomp_sha256"],
            "probes": probes,
            "network": view.network,
            "enforcement": view.enforcement,
            "gateway": gateway,
        }
        if failures:
            raise HarnessRefusal(*("egress:" + code for code in failures))
        return self.verdict

    def release(self):
        self._services.release()


def launch(spec, services, timeout=60, gate=None):
    """Run spec.argv behind its own gate. The services are held on every way out."""
    gate = gate or EgressGate(spec, services)
    try:
        return netbox.run_boxed(gate=gate, timeout=timeout, **spec.arguments())
    finally:
        services.hold()


def trial_spec(trial, argv, environment, mode, ports, unix_paths=None, broken=None,
               test_only_links=()):
    """The specification of a start in this trial. Returns it with what broken needs."""
    if broken is not None and broken not in egress_probe.BROKEN:
        raise HarnessRefusal("unknown_self_test")
    uplink = egress_probe.BrokenUplink(broken)
    ports = dict(ports)
    if broken == "dead_gateway":
        ports[common.PORT_PROXY] = trial.socket_path("dead")
    spec = LaunchSpec(
        tuple(argv), dict(environment), trial.path("work"), mode, tuple(trial.read_only),
        tuple(trial.read_write), ports, dict(unix_paths or {}), (trial.control,),
        tuple(test_only_links), uplink.substitutes,
    )
    return spec, uplink


def probe(trial, mode, environment, broken=None, timeout=3):
    """Check a trial's box without starting a CLI. Returns the verdict, also a failed one."""
    services = Services(trial, open_gateway=broken == "open_gateway")
    spec, uplink = trial_spec(trial, ["/bin/true"], environment, mode, services.ports,
                              broken=broken)
    gate = EgressGate(spec, services, timeout)
    try:
        launch(spec, services, gate=gate)
    except HarnessRefusal:
        if gate.verdict is None or gate.verdict["passed"]:
            raise
    finally:
        uplink.close()
    return gate.verdict


def main():
    from fixture_gen import Trial
    from preflight import worker_environment

    with Trial("probe") as trial:
        verdict = probe(trial, netbox.probe_capabilities()["mode"], worker_environment(trial))
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
