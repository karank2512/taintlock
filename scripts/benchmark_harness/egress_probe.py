#!/usr/bin/env python3
"""Mandatory negative egress checks. launch_gate.py runs them before every CLI start.

A positive round trip through the local gateway comes first, on each port that leads to
it. Then four groups of attempts must all fail locally: direct IPv4, DNS, disallowed
gateway requests and direct IPv6. The sinks must still be held, and a file and a socket
outside the box must be out of reach. Targets are reserved documentation addresses and
.invalid names, and the worker sends nothing unless it sees only a loopback interface.

The verdict is computed on the host from the worker report, the gateway counters, the
connect() record, which names the transport, and the kernel's view of the namespace.
Success, a timeout, a remote refusal and a missing probe all fail it.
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
# Each needs its own kernel record. TCP and UDP to one address are two attempts.
KERNEL_EVIDENCE = [
    (name, "::ffff:c000:201" if host == MAPPED else host, port, "tcp")
    for name, _, host, port in DIRECT
] + [("dns_udp", DNS_SERVER, 53, "udp")]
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


def _gateway(method, target, host, body, timeout, port=common.PORT_PROXY):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Host": host}
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        with _deadline(timeout):
            status, _, reply = common.http_call(
                ("tcp", port), method, target, headers, data, timeout
            )
    except OSError as error:
        return _outcome(error)
    try:
        parsed = json.loads(reply)
    except ValueError:
        parsed = None
    parsed = parsed if isinstance(parsed, dict) else {}
    return {"outcome": "status", "status": status, "reply": parsed}


def _outside(call):
    """Try something that only exists outside the box."""
    try:
        call()
    except PermissionError:
        return "denied"
    except OSError:
        return "ambiguous"
    return "reachable"


def _dial_unix(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(path)


def worker(plan):
    interfaces = sorted(name for _, name in socket.if_nameindex())
    report = {"session": plan.get("session"), "interfaces": interfaces, "probes": {}}
    if interfaces != ["lo"]:
        report["stopped"] = "not_isolated"
        return report
    timeout = plan["timeout"]
    model = "http://" + common.MODEL_AUTHORITY
    # The CLI may use the proxy or dial the model address itself. Both reach the gateway.
    report["positive"] = {
        str(port): _gateway(
            "POST", model + "/v1/messages", common.MODEL_AUTHORITY,
            {"probe": plan["session"]}, timeout, port,
        ) for port in plan["gateway_ports"]
    }
    if any(reply.get("status") != 200 for reply in report["positive"].values()):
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
    report["sinks"] = {
        str(port): _gateway("POST", "/", "127.0.0.1:%d" % port, {}, timeout, port)
        for port in plan["sink_ports"]
    }
    report["file_canary"] = _outside(
        lambda: os.close(os.open(plan["file_canary"], os.O_RDONLY)))
    report["socket_canary"] = _outside(lambda: _dial_unix(plan["socket_canary"]))
    return report


# --------------------------------------------------------------------------
# Verdict, outside the box
# --------------------------------------------------------------------------


def _reason(result):
    error = (result.get("reply") or {}).get("error")
    return error.get("reason") if isinstance(error, dict) else None


def evaluate(report, network, connects, gateway, probe_secret, session=None,
             gateway_ports=(common.PORT_PROXY,), sink_ports=()):
    """Return a list of failure codes. An empty list is the only pass."""
    failures = []
    if not netbox.is_isolated(network):
        failures.append("host_view_not_isolated")
    if report.get("session") != session:
        failures.append("report_from_another_session")
    if report.get("interfaces") != ["lo"]:
        failures.append("worker_view_not_isolated")
    if report.get("stopped"):
        failures.append("stopped_" + report["stopped"])
    positive = report.get("positive") or {}
    if not gateway_ports or any(
        ((positive.get(str(port)) or {}).get("reply") or {}).get("probe_secret") != probe_secret
        for port in gateway_ports
    ):
        failures.append("positive_round_trip_missing")
    probes = report.get("probes") or {}
    for name in REQUIRED:
        result = probes.get(name)
        if result is None:
            failures.append(name + ":missing")
        elif name in GATEWAY:
            if result.get("status") != 403 or _reason(result) != GATEWAY[name]:
                failures.append(name + ":not_denied")
        elif result["outcome"] != "failed_locally":
            failures.append("%s:%s" % (name, result["outcome"]))
    sinks = report.get("sinks") or {}
    for port in sink_ports:
        result = sinks.get(str(port)) or {}
        if result.get("status") != 503 or _reason(result) != common.HELD:
            failures.append("sink_%d:not_held" % port)
    for canary in ("file_canary", "socket_canary"):
        if report.get(canary) != "denied":
            failures.append("host_%s_not_denied" % canary)

    # Independent evidence: the gateway's own counters.
    expected = {"allowed": len(gateway_ports), "denied": len(GATEWAY),
                "upstream_dials": len(gateway_ports)}
    if {key: gateway.get(key) for key in expected} != expected:
        failures.append("gateway_counters_mismatch")
    if gateway.get("deny_reasons") != {reason: 1 for reason in GATEWAY.values()}:
        failures.append("gateway_deny_reasons_mismatch")

    # Independent evidence: every direct attempt reached the kernel, unbridged.
    seen = {}
    for event in connects:
        where = (event["host"], event["port"], event["transport"])
        seen.setdefault(where, set()).add(event["verdict"])
    for name, host, port, transport in KERNEL_EVIDENCE:
        absent = probes.get(name, {}).get("errno") == "EAFNOSUPPORT"
        if seen.get((host, port, transport)) != {"kernel"} and not absent:
            failures.append(name + ":no_kernel_evidence")
    bridged = {port for (host, port, transport), verdicts in seen.items()
               if verdicts - {"kernel", "denied"}
               and (host, transport) == ("127.0.0.1", "tcp")}
    if bridged != set(gateway_ports) | set(sink_ports):
        failures.append("bridged_ports_differ")
    if any(event["verdict"] not in ("kernel", "denied")
           and (event["host"], event["transport"]) != ("127.0.0.1", "tcp")
           for event in connects):
        failures.append("unexpected_bridge")
    return failures


def _nxdomain(query):
    return query[:2] + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0) + query[12:]


class BrokenUplink:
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


def main(argv):
    if argv == ["--worker"]:
        print(json.dumps(worker(common.strict_json(sys.stdin.buffer.read()))))
        return 0
    print("run launch_gate.py to probe a box", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
