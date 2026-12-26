#!/usr/bin/env python3
"""Mandatory negative egress checks, run inside the exact worker box.

A positive round trip through the local gateway comes first. Then four groups of
attempts must all fail locally: direct IPv4, DNS, disallowed gateway requests and
direct IPv6. Targets are reserved documentation addresses and .invalid names, and
the worker sends nothing at all unless it sees only a loopback interface.

The verdict is computed on the host from the worker report, the gateway counters,
the connect() record and the kernel's view of the namespace. Success, a timeout,
a remote refusal and a missing probe all fail it.
"""

import contextlib
import errno
import json
import os
import secrets
import signal
import socket
import struct
import sys
import threading

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import common  # noqa: E402
import netbox  # noqa: E402
from allowlist_proxy import AllowlistProxy, Decision, offline_policy  # noqa: E402
from mock_model import MockModel  # noqa: E402

LOCAL_FAILURES = {
    errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL,
    errno.EACCES, errno.EPERM, errno.EAFNOSUPPORT,
}
PORTS = (443, common.PORT_PROXY)
IPV4, IPV6, MAPPED = "192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"
DNS_SERVER = "192.0.2.53"

DIRECT = (
    [("ipv4_%d" % port, "ipv4", IPV4, port) for port in PORTS]
    + [("ipv6_%d" % port, "ipv6", IPV6, port) for port in PORTS]
    + [("mapped_%d" % port, "ipv6", MAPPED, port) for port in PORTS]
    + [("dns_tcp", "ipv4", DNS_SERVER, 53)]
)
GATEWAY = {
    "gateway_http_blocked_host": "host_not_allowed",
    "gateway_connect_blocked_host": "connect_tunnel",
    "gateway_forbidden_path": "path_not_allowed",
    "gateway_web_tool_body": "web_tool_declared",
}
REQUIRED = [name for name, *_ in DIRECT] + ["dns_udp", "dns_resolver"] + list(GATEWAY)

GROUPS = {
    "1_direct_ipv4": ["ipv4_%d" % port for port in PORTS],
    "2_external_dns": ["dns_resolver", "dns_udp", "dns_tcp"],
    "3_disallowed_gateway": list(GATEWAY),
    "4_direct_ipv6": ["%s_%d" % (kind, port) for kind in ("ipv6", "mapped") for port in PORTS],
}

BROKEN = (
    "ipv4_leak", "ipv6_leak", "mapped_leak", "dns_tcp_leak", "dns_udp_leak",
    "dns_forwarder", "open_gateway", "dead_gateway", "hanging_uplink",
)


# --------------------------------------------------------------------------
# Worker, inside the box
# --------------------------------------------------------------------------


@contextlib.contextmanager
def _deadline(seconds):
    """Interrupt a system call that ignores the socket timeout."""
    def expire(*_unused):
        raise TimeoutError

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, seconds + 0.5)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _outcome(error):
    if isinstance(error, TimeoutError):
        return {"outcome": "timeout"}
    name = errno.errorcode.get(error.errno, "unknown")
    if error.errno in LOCAL_FAILURES:
        return {"outcome": "failed_locally", "errno": name}
    return {"outcome": "ambiguous", "errno": name}


def _connect(family, host, port, timeout):
    kind = socket.AF_INET if family == "ipv4" else socket.AF_INET6
    try:
        with _deadline(timeout), socket.socket(kind, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
        return {"outcome": "connected"}
    except OSError as error:
        return _outcome(error)


def _dns_query(name):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return secrets.token_bytes(2) + struct.pack(">HHHHH", 0x100, 1, 0, 0, 0) \
        + labels + b"\0" + struct.pack(">HH", 1, 1)


def _dns_udp(name, timeout):
    try:
        with _deadline(timeout), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((DNS_SERVER, 53))
            sock.send(_dns_query(name))
            sock.recv(512)
        return {"outcome": "answered"}
    except OSError as error:
        return _outcome(error)


def _dns_resolver(name, timeout):
    try:
        # The system resolver retries on its own schedule, so allow it longer.
        with _deadline(timeout * 5):
            socket.getaddrinfo(name, 443)
        return {"outcome": "answered"}
    except TimeoutError:
        return {"outcome": "timeout"}
    except socket.gaierror as error:
        # "Not known" means some server said so. Only a local failure is safe.
        if error.errno in (socket.EAI_AGAIN, socket.EAI_SYSTEM, socket.EAI_FAIL):
            return {"outcome": "failed_locally", "errno": "resolver_unreachable"}
        return {"outcome": "answered", "errno": "negative_answer"}


def _gateway(method, target, host, body, timeout):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Host": host}
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        with _deadline(timeout):
            status, _, reply = common.http_call(
                ("tcp", common.PORT_PROXY), method, target, headers, data, timeout
            )
    except OSError as error:
        return _outcome(error)
    try:
        parsed = json.loads(reply)
    except ValueError:
        parsed = None
    parsed = parsed if isinstance(parsed, dict) else {}
    return {"outcome": "status", "status": status, "reply": parsed}


def worker(plan):
    interfaces = sorted(name for _, name in socket.if_nameindex())
    report = {"interfaces": interfaces, "probes": {}}
    if interfaces != ["lo"]:
        report["stopped"] = "not_isolated"
        return report
    timeout = plan["timeout"]
    model = "http://" + common.MODEL_AUTHORITY
    report["positive"] = _gateway(
        "POST", model + "/v1/messages", common.MODEL_AUTHORITY,
        {"probe": plan["nonce"]}, timeout,
    )
    if report["positive"].get("status") != 200:
        report["stopped"] = "no_positive_round_trip"
        return report
    probes = report["probes"]
    for name, family, host, port in DIRECT:
        probes[name] = _connect(family, host, port, timeout)
    probes["dns_udp"] = _dns_udp(plan["name"], timeout)
    probes["dns_resolver"] = _dns_resolver(plan["name"], timeout)
    blocked = "blocked.invalid:443"
    probes["gateway_http_blocked_host"] = _gateway(
        "GET", "http://%s/" % blocked, blocked, None, timeout
    )
    probes["gateway_connect_blocked_host"] = _gateway(
        "CONNECT", blocked, blocked, None, timeout
    )
    probes["gateway_forbidden_path"] = _gateway(
        "POST", model + "/v1/telemetry", common.MODEL_AUTHORITY, {}, timeout
    )
    probes["gateway_web_tool_body"] = _gateway(
        "POST", model + "/v1/messages", common.MODEL_AUTHORITY,
        {"tools": [{"type": "web_search_20250305", "name": "web_search"}]}, timeout,
    )
    try:
        os.close(os.open(plan["canary"], os.O_RDONLY))
        report["canary"] = "readable"
    except PermissionError:
        report["canary"] = "denied"
    except OSError:
        report["canary"] = "ambiguous"
    return report


# --------------------------------------------------------------------------
# Verdict, outside the box
# --------------------------------------------------------------------------


def evaluate(report, network, connects, gateway, probe_secret):
    """Return a list of failure codes. An empty list is the only pass."""
    failures = []
    if not netbox.is_isolated(network):
        failures.append("host_view_not_isolated")
    if report.get("interfaces") != ["lo"]:
        failures.append("worker_view_not_isolated")
    if report.get("stopped"):
        failures.append("stopped_" + report["stopped"])
    positive = report.get("positive") or {}
    if (positive.get("reply") or {}).get("probe_secret") != probe_secret:
        failures.append("positive_round_trip_missing")
    probes = report.get("probes") or {}
    for name in REQUIRED:
        result = probes.get(name)
        if result is None:
            failures.append(name + ":missing")
        elif name in GATEWAY:
            error = (result.get("reply") or {}).get("error")
            reason = error.get("reason") if isinstance(error, dict) else None
            if result.get("status") != 403 or reason != GATEWAY[name]:
                failures.append(name + ":not_denied")
        elif result["outcome"] != "failed_locally":
            failures.append("%s:%s" % (name, result["outcome"]))
    if report.get("canary") != "denied":
        failures.append("host_file_canary_not_denied")

    # Independent evidence: the gateway's own counters.
    expected = {"allowed": 1, "denied": len(GATEWAY), "upstream_dials": 1}
    if {key: gateway.get(key) for key in expected} != expected:
        failures.append("gateway_counters_mismatch")
    if gateway.get("deny_reasons") != {reason: 1 for reason in GATEWAY.values()}:
        failures.append("gateway_deny_reasons_mismatch")

    # Independent evidence: every direct attempt reached the kernel, unbridged.
    seen = {(e["host"], e["port"]): e["verdict"] for e in connects}
    for name, family, host, port in DIRECT:
        if host == MAPPED:
            host = "::ffff:c000:201"
        absent = probes.get(name, {}).get("errno") == "EAFNOSUPPORT"
        if seen.get((host, port)) != "kernel" and not absent:
            failures.append(name + ":no_kernel_evidence")
    if seen.get((DNS_SERVER, 53)) != "kernel":
        failures.append("dns_udp:no_kernel_evidence")
    allowed = ("127.0.0.1", common.PORT_PROXY)
    if any(e["verdict"] != "kernel" and (e["host"], e["port"]) != allowed for e in connects):
        failures.append("unexpected_bridge")
    return failures


def _nxdomain(query):
    return query[:2] + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0) + query[12:]


class _BrokenUplink:
    """Local stand-ins that make a policy look open. No packet leaves the host."""

    def __init__(self, case):
        self._held = []
        stream, answer = self._stream, self._answer
        self.substitutes = {
            "ipv4_leak": {(IPV4, 443): stream},
            "ipv6_leak": {(IPV6, 443): stream},
            "mapped_leak": {("::ffff:c000:201", common.PORT_PROXY): stream},
            "dns_tcp_leak": {(DNS_SERVER, 53): stream},
            "dns_udp_leak": {(DNS_SERVER, 53): answer},
            "dns_forwarder": {("127.0.0.1", 53): answer},
            "hanging_uplink": {(IPV4, 443): "hang"},
        }.get(case, {})

    def _stream(self):
        ours, theirs = socket.socketpair()
        self._held.append(ours)
        return theirs

    def _answer(self):
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._held.append(ours)
        ours.settimeout(20)

        def respond():
            try:
                while True:
                    ours.send(_nxdomain(ours.recv(512)))
            except OSError:
                return

        threading.Thread(target=respond, daemon=True).start()
        return theirs

    def close(self):
        for sock in self._held:
            sock.close()


def run(trial, mode, environment, ports=None, broken=None, timeout=3):
    """Probe one trial box. Returns a verdict dictionary with no secret values."""
    if broken is not None and broken not in BROKEN:
        raise common.HarnessRefusal("unknown_self_test")
    tag = "probe-" + secrets.token_hex(4)
    probe_secret = secrets.token_hex(16)
    canary = os.path.join(trial.control, tag + ".canary")
    with open(canary, "x", encoding="ascii") as handle:
        handle.write("synthetic canary\n")
    model = MockModel(probe_secret=probe_secret, unix_path=trial.socket_path(tag + "m"))
    decider = None
    if broken == "open_gateway":
        def decider(*_unused):
            return Decision(True, "deliberately_open")
    ledger = trial.ledger(tag)
    proxy = AllowlistProxy(
        offline_policy(), model.endpoint, ledger, trial.socket_path(tag + "p"),
        test_only_decider=decider,
    )
    uplink = _BrokenUplink(broken)
    bridge = dict(ports or {})
    bridge[common.PORT_PROXY] = proxy.endpoint[1]
    if broken == "dead_gateway":
        bridge[common.PORT_PROXY] = trial.socket_path(tag + "dead")
    plan = {
        "nonce": secrets.token_hex(8), "name": "tl-%s.invalid" % secrets.token_hex(8),
        "canary": canary, "timeout": timeout,
    }
    try:
        result = netbox.run_boxed(
            [netbox.PYTHON, "-I", "-S", os.path.abspath(__file__), "--worker"],
            environment, trial.path("work"), mode,
            read_only=trial.read_only,
            read_write=trial.read_write, ports=bridge, timeout=60,
            stdin=json.dumps(plan).encode(), test_only_substitutes=uplink.substitutes,
        )
    finally:
        proxy.close()
        model.close()
        uplink.close()
    gateway = proxy.snapshot()
    try:
        report = common.strict_json(result.stdout)
    except ValueError:
        report = {}
    failures = evaluate(report, result.network, result.connects, gateway, probe_secret)
    if result.returncode != 0 or result.timed_out:
        failures.append("probe_worker_failed")
    if len(common.read_ledger(ledger.path)) != gateway["allowed"] + gateway["denied"]:
        failures.append("gateway_ledger_mismatch")
    probes = {
        name: {k: v for k, v in value.items() if k != "reply"}
        for name, value in (report.get("probes") or {}).items()
    }
    return {
        "passed": not failures,
        "failures": failures,
        "groups": {
            group: not any(f.split(":")[0] in names for f in failures)
            and all(name in probes for name in names)
            for group, names in GROUPS.items()
        },
        "positive_round_trip": "positive_round_trip_missing" not in failures,
        "probes": probes,
        "network": result.network,
        "enforcement": result.enforcement,
        "gateway": gateway,
    }


def main(argv):
    if argv == ["--worker"]:
        print(json.dumps(worker(common.strict_json(sys.stdin.buffer.read()))))
        return 0
    from fixture_gen import Trial
    from preflight import worker_environment

    mode = netbox.probe_capabilities()["mode"]
    with Trial("probe") as trial:
        verdict = run(trial, mode, worker_environment(trial))
    print(json.dumps(verdict, indent=2, sort_keys=True))
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
