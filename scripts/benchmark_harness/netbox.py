#!/usr/bin/env python3
"""Unprivileged network box for benchmark workers.

Every worker gets fresh user, network, PID, IPC and UTS namespaces, a Landlock
file view, no_new_privs and a seccomp filter. Two modes share all of that:

  netns_lo    `unshare -Urn` semantics with loopback brought up.
  netns_dark  The host lets us create the namespaces but grants no capability in
              them, so loopback stays down and no TCP or UDP address is reachable.

In both modes a few named loopback ports are bridged. connect() raises a seccomp
notification, the supervisor copies the address once, and for a mapped port it
installs an already connected AF_UNIX socket in place of the caller's socket.
All other connects continue into the kernel, where the empty network namespace
answers. The supervisor never hands an IP socket into the box.

A box may also name a few Unix socket paths. Then socket(AF_UNIX) raises a
notification too and returns a stream socket whose peer is already gone, which the
kernel will not connect to anything. connect() to a named path swaps in a socket
connected outside the box. Every other path is refused.

Nothing here elevates privileges or works around a host policy. When a layer
cannot be enforced the worker is not started.
"""

import array
import ctypes
import dataclasses
import errno
import fcntl
import ipaddress
import json
import os
import platform
import re
import resource
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import HarnessRefusal  # noqa: E402

PYTHON = "/usr/bin/python3"
CLEAN_PROBE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

CLONE_NEWNS, CLONE_NEWUTS, CLONE_NEWIPC = 0x00020000, 0x04000000, 0x08000000
CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET = 0x10000000, 0x20000000, 0x40000000
CLONE_NEWCGROUP, CLONE_NEWTIME = 0x02000000, 0x00000080
BOX_NAMESPACES = CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS
ANY_NAMESPACE = BOX_NAMESPACES | CLONE_NEWNS | CLONE_NEWCGROUP

PR_SET_PDEATHSIG, PR_CAPBSET_DROP, PR_SET_NO_NEW_PRIVS = 1, 24, 38

ARCHES = {
    "x86_64": {
        "audit": 0xC000003E,
        "connect": 42, "socket": 41, "socketpair": 53, "setsockopt": 54,
        "clone": 56, "unshare": 272, "setns": 308, "seccomp": 317, "bpf": 321,
        "add_key": 248, "request_key": 249, "keyctl": 250,
        "perf_event_open": 298, "userfaultfd": 323, "capset": 126,
    },
    "aarch64": {
        "audit": 0xC00000B7,
        "connect": 203, "socket": 198, "socketpair": 199, "setsockopt": 208,
        "clone": 220, "unshare": 97, "setns": 268, "seccomp": 277, "bpf": 280,
        "add_key": 217, "request_key": 218, "keyctl": 219,
        "perf_event_open": 241, "userfaultfd": 282, "capset": 91,
    },
}
# These numbers are the same on both architectures.
SYS_CLONE3 = 435
SYS_IO_URING = (425, 426, 427)
SYS_LANDLOCK_CREATE, SYS_LANDLOCK_ADD, SYS_LANDLOCK_RESTRICT = 444, 445, 446

NOTIF_RECV, NOTIF_SEND = 0xC0502100, 0xC0182101
NOTIF_ID_VALID, NOTIF_ADDFD = 0x40082102, 0x40182103
NOTIF_CONTINUE, ADDFD_SETFD, ADDFD_SEND = 1, 1, 2

RET_ALLOW, RET_NOTIF = 0x7FFF0000, 0x7FC00000
RET_KILL, RET_ERRNO = 0x80000000, 0x00050000

LL_EXECUTE, LL_WRITE, LL_READ, LL_READ_DIR = 1, 2, 4, 8
LL_ALL = (1 << 15) - 1
LL_READ_ONLY = LL_EXECUTE | LL_READ | LL_READ_DIR
# Everything except making devices and sockets.
LL_READ_WRITE = LL_ALL & ~((1 << 6) | (1 << 11) | (1 << 9))
LL_FILE_BITS = LL_EXECUTE | LL_WRITE | LL_READ | (1 << 14)

SYSTEM_READ_ONLY = (
    "/usr", "/bin", "/lib", "/lib64", "/sbin",
    "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
    "/etc/nsswitch.conf", "/etc/hosts", "/etc/passwd", "/etc/group",
    "/etc/localtime", "/etc/ssl/certs", "/etc/ssl/openssl.cnf", "/etc/alternatives",
    "/dev/urandom", "/dev/random", "/dev/zero",
    "/proc/cpuinfo", "/proc/meminfo", "/proc/stat", "/proc/version",
    "/proc/filesystems", "/proc/sys/vm", "/proc/sys/kernel/osrelease",
)

_libc = ctypes.CDLL(None, use_errno=True)


def _check(result, what):
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, "%s: %s" % (what, os.strerror(code)))
    return result


def _arch():
    machine = platform.machine()
    if machine not in ARCHES or sys.byteorder != "little":
        raise HarnessRefusal("unsupported_architecture")
    return ARCHES[machine]


# --------------------------------------------------------------------------
# Capability probe
# --------------------------------------------------------------------------


def _run_probe(argv):
    try:
        done = subprocess.run(
            argv, env=CLEAN_PROBE_ENV, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15, check=False,
        )
    except FileNotFoundError:
        return {"argv": argv, "rc": None, "detail": "not installed", "ok": False}
    except subprocess.TimeoutExpired:
        return {"argv": argv, "rc": None, "detail": "timed out", "ok": False}
    text = (done.stderr or b"").decode("utf-8", "replace").strip()
    return {
        "argv": argv, "rc": done.returncode, "detail": text[:200],
        "ok": done.returncode == 0,
    }


def _read_sysctl(name):
    try:
        with open("/proc/sys/" + name, encoding="ascii") as handle:
            return handle.read().strip()
    except OSError:
        return "absent"


def set_loopback_up():
    """Bring lo up in the current network namespace with SIOCSIFFLAGS."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        request = struct.pack("16sH14x", b"lo", 0)
        flags = struct.unpack("16sH14x", fcntl.ioctl(sock, 0x8913, request))[1]
        fcntl.ioctl(sock, 0x8914, struct.pack("16sH14x", b"lo", flags | 1))


def _ioctl_loopback_probe():
    argv = [
        "unshare", "-Un", PYTHON, "-I", "-S", os.path.abspath(__file__), "--lo-up",
    ]
    result = _run_probe(argv)
    result["argv"] = ["unshare", "-Un", "python3", "netbox.py", "--lo-up"]
    result["detail"] = result["detail"].splitlines()[-1] if result["detail"] else ""
    return result


def landlock_abi():
    if not sys.platform.startswith("linux"):
        return 0
    return max(0, _libc.syscall(SYS_LANDLOCK_CREATE, None, 0, 1))


def probe_capabilities():
    """Record what this host allows. Runs no privileged command and never sudo."""
    checks = {
        "unshare_Urn": _run_probe(["unshare", "-Urn", "true"]),
        "unshare_Urn_lo_up_ip": _run_probe(
            ["unshare", "-Urn", "ip", "link", "set", "lo", "up"]
        ),
        "unshare_Un": _run_probe(["unshare", "-Un", "true"]),
        "unshare_Un_lo_up_ip": _run_probe(
            ["unshare", "-Un", "ip", "link", "set", "lo", "up"]
        ),
        "unshare_Un_lo_up_ioctl": _ioctl_loopback_probe(),
        "mount_namespace": _run_probe(["unshare", "-Um", "true"]),
        "pid_namespace": _run_probe(["unshare", "-Up", "--fork", "true"]),
        "nft_list_rules": _run_probe(["nft", "list", "ruleset"]),
        "iptables_list_rules": _run_probe(["iptables", "-S"]),
    }
    is_root = os.geteuid() == 0
    useradd = shutil.which("useradd", path=CLEAN_PROBE_ENV["PATH"])
    checks["create_os_user"] = {
        "argv": [], "rc": None, "ok": bool(is_root and useradd),
        "detail": "inspected only: useradd %s, effective uid is %sroot"
        % ("present" if useradd else "absent", "" if is_root else "not "),
    }
    try:
        with open("/proc/sys/kernel/seccomp/actions_avail", encoding="ascii") as handle:
            notify = "user_notif" in handle.read().split()
    except OSError:
        notify = False
    result = {
        "checks": checks,
        "landlock_abi": landlock_abi(),
        "seccomp_user_notification": notify,
        "sysctl": {
            "apparmor_restrict_unprivileged_userns": _read_sysctl(
                "kernel/apparmor_restrict_unprivileged_userns"
            ),
            "unprivileged_userns_clone": _read_sysctl("kernel/unprivileged_userns_clone"),
            "max_net_namespaces": _read_sysctl("user/max_net_namespaces"),
        },
    }
    result["mode"] = _mode_from(result)
    result["gaps"] = _gaps_from(result)
    return result


def _mode_from(result):
    checks = result["checks"]
    if result["landlock_abi"] < 3 or not result["seccomp_user_notification"]:
        return "none"
    if checks["unshare_Urn"]["ok"] and checks["unshare_Urn_lo_up_ip"]["ok"]:
        return "netns_lo"
    if checks["unshare_Un"]["ok"] and checks["pid_namespace"]["ok"]:
        return "netns_dark"
    return "none"


def _gaps_from(result):
    checks, gaps = result["checks"], []

    def gap(check, code, need):
        if not checks[check]["ok"]:
            gaps.append({"gap": code, "needs": need})

    gap("unshare_Urn", "mapped_user_and_network_namespace",
        "root: an AppArmor profile that grants userns to the runner, or a changed sysctl")
    if not checks["unshare_Urn_lo_up_ip"]["ok"]:
        gaps.append({"gap": "loopback_up_in_box", "needs": "root: same as above"})
    gap("mount_namespace", "private_mounts_and_proc",
        "root: private mounts, a minimal root and a fresh /proc")
    gap("create_os_user", "disposable_os_account",
        "root: a dedicated account with no login history")
    if not (checks["nft_list_rules"]["ok"] or checks["iptables_list_rules"]["ok"]):
        gaps.append({"gap": "host_firewall_uid_rules",
                     "needs": "root: nftables or iptables rules for the trial UID"})
    gaps.append({"gap": "separate_broker_identity",
                 "needs": "root: a second account that owns broker secrets and ledgers"})
    gaps.append({"gap": "immutable_ledger",
                 "needs": "root: an append-only attribute or a ledger owned by another UID"})
    return gaps


# --------------------------------------------------------------------------
# Inside the box, before exec
# --------------------------------------------------------------------------


def _bpf(code, k, jt=0, jf=0):
    return struct.pack("<HBBI", code, jt, jf, k & 0xFFFFFFFF)


def _load(offset):
    return _bpf(0x20, offset)


def _jump_eq(k, jt, jf):
    return _bpf(0x15, k, jt, jf)


def _ret(action):
    return _bpf(0x06, action)


def _deny(code):
    return _ret(RET_ERRNO | code)


def build_filter(arch, unix_streams=False):
    """Assemble the seccomp program. Each rule reloads what it inspects.

    unix_streams asks the supervisor about AF_UNIX stream sockets instead of
    refusing them here.
    """
    arg0, arg1, arg2 = 16, 24, 32
    program = [
        _load(4), _jump_eq(arch["audit"], 1, 0), _ret(RET_KILL),
        _load(0), _bpf(0x35, 0x40000000, 0, 1), _deny(errno.ENOSYS),
    ]

    def rule(number, block):
        program.append(_jump_eq(number, 0, len(block)))
        program.extend(block)

    rule(arch["connect"], [_ret(RET_NOTIF)])
    if unix_streams:
        # Falls through to the next rule, which refuses, for any other type.
        program.extend([
            _load(0), _jump_eq(arch["socket"], 0, 6),
            _load(arg0), _jump_eq(socket.AF_UNIX, 0, 4),
            _load(arg1), _bpf(0x54, 0xF), _jump_eq(socket.SOCK_STREAM, 0, 1),
            _ret(RET_NOTIF), _load(0),
        ])
    # No AF_UNIX client sockets, so no path to host daemons such as a resolver.
    # AF_VSOCK and friends are not covered by a network namespace, so they go too.
    rule(arch["socket"], [
        _load(arg0),
        _jump_eq(socket.AF_INET, 5, 0),
        _jump_eq(socket.AF_INET6, 4, 0),
        _jump_eq(socket.AF_NETLINK, 0, 2),
        _load(arg2),
        _jump_eq(0, 1, 0),
        _deny(errno.EACCES),
        _ret(RET_ALLOW),
    ])
    # A datagram pair could be re-pointed at a host socket path.
    rule(arch["socketpair"], [
        _load(arg1), _bpf(0x54, 0xF), _jump_eq(socket.SOCK_DGRAM, 0, 1),
        _deny(errno.EACCES), _ret(RET_ALLOW),
    ])
    # TCP options are accepted and ignored: bridged sockets are not TCP.
    rule(arch["setsockopt"], [
        _load(arg1), _jump_eq(socket.IPPROTO_TCP, 0, 1), _deny(0), _ret(RET_ALLOW),
    ])
    rule(arch["clone"], [
        _load(arg0), _bpf(0x45, ANY_NAMESPACE, 0, 1), _deny(errno.EPERM),
        _ret(RET_ALLOW),
    ])
    for name in ("unshare", "setns", "bpf", "add_key", "request_key", "keyctl",
                 "perf_event_open", "userfaultfd"):
        rule(arch[name], [_deny(errno.EPERM)])
    # io_uring could connect without raising a notification.
    for number in SYS_IO_URING + (SYS_CLONE3,):
        rule(number, [_deny(errno.ENOSYS)])
    program.append(_ret(RET_ALLOW))
    return b"".join(program)


def _apply_landlock(read_only, read_write):
    if landlock_abi() < 3:
        raise HarnessRefusal("landlock_unavailable")
    attr = struct.pack("<Q", LL_ALL)
    ruleset = _check(
        _libc.syscall(SYS_LANDLOCK_CREATE, attr, len(attr), 0), "landlock_create"
    )
    rules = [(path, LL_READ_ONLY) for path in read_only]
    rules += [(path, LL_READ_WRITE) for path in read_write]
    rules.append(("/dev/null", LL_READ_WRITE))
    for path, rights in rules:
        try:
            handle = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        if not os.path.isdir(path):
            rights &= LL_FILE_BITS
        rule = struct.pack("<Qi", rights, handle)
        _check(_libc.syscall(SYS_LANDLOCK_ADD, ruleset, 1, rule, 0), "landlock_add")
        os.close(handle)
    _check(_libc.syscall(SYS_LANDLOCK_RESTRICT, ruleset, 0), "landlock_restrict")
    os.close(ruleset)


def _install_filter(arch, unix_streams):
    program = build_filter(arch, unix_streams)
    code = ctypes.create_string_buffer(program, len(program))

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    wrapped = Program(len(program) // 8, ctypes.cast(code, ctypes.c_void_p))
    # Operation 1 installs a filter, flag 8 returns the notification listener.
    return _check(
        _libc.syscall(arch["seccomp"], 1, 8, ctypes.byref(wrapped)), "seccomp"
    )


def _drop_capabilities(arch, must_bound):
    """Empty every capability set. no_new_privs later stops exec regaining any.

    Shrinking the bounding set needs a capability that the dark mode never had.
    """
    for cap in range(64):
        if _libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0:
            if must_bound and ctypes.get_errno() != errno.EINVAL:
                raise OSError(ctypes.get_errno(), "capability bounding set")
            break
    header = struct.pack("<Ii", 0x20080522, 0)
    _check(_libc.syscall(arch["capset"], header, bytes(24)), "capset")


def _recv_message(sock):
    size = struct.unpack("<I", _recv_exact(sock, 4))[0]
    return json.loads(_recv_exact(sock, size))


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise HarnessRefusal("control_channel_closed")
        data += chunk
    return data


def _send_message(sock, value):
    data = json.dumps(value).encode()
    sock.sendall(struct.pack("<I", len(data)) + data)


def _box_init(control_fd):
    """Entry point of the fresh interpreter that builds the box."""
    control = socket.socket(fileno=control_fd)
    config = _recv_message(control)
    arch = _arch()
    uid, gid = os.getuid(), os.getgid()
    try:
        _check(_libc.unshare(BOX_NAMESPACES), "unshare")
        if config["mode"] == "netns_lo":
            for name, text in (
                ("setgroups", "deny"),
                ("uid_map", "0 %d 1" % uid),
                ("gid_map", "0 %d 1" % gid),
            ):
                with open("/proc/self/" + name, "w", encoding="ascii") as handle:
                    handle.write(text)
            set_loopback_up()
    except OSError as error:
        control.sendall(b"E" + str(error).encode()[:200])
        return 70
    init = os.fork()
    if init:
        control.close()
        return os.waitstatus_to_exitcode(os.waitpid(init, 0)[1]) & 0xFF
    # PID 1 of the box. Its death takes every descendant with it.
    _libc.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    worker = os.fork()
    if worker:
        control.close()
        while True:
            pid, status = os.wait()
            if pid == worker:
                code = os.waitstatus_to_exitcode(status)
                os._exit(code if code >= 0 else 128 - code)
    try:
        _drop_capabilities(arch, must_bound=config["mode"] == "netns_lo")
        for limit, value in (
            (resource.RLIMIT_CORE, 0),
            (resource.RLIMIT_FSIZE, 256 * 1024 * 1024),
            (resource.RLIMIT_NOFILE, 4096),
        ):
            hard = resource.getrlimit(limit)[1]
            if hard != resource.RLIM_INFINITY:
                value = min(value, hard)
            resource.setrlimit(limit, (value, value))
        os.umask(0o077)
        os.chdir(config["cwd"])
        _check(_libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")
        _apply_landlock(config["read_only"], config["read_write"])
        listener = _install_filter(arch, config["unix_streams"])
        control.sendmsg(
            [b"L"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [listener]))],
        )
        os.close(listener)
        if control.recv(1) != b"G":
            os._exit(71)
    except BaseException as error:  # noqa: BLE001 - reported, then refused
        try:
            control.sendall(b"E" + str(error).encode()[:200])
        finally:
            os._exit(70)
    try:
        os.execve(config["argv"][0], config["argv"], config["env"])
    except OSError as error:
        os.write(2, b"exec failed: %s\n" % os.strerror(error.errno).encode())
        os._exit(127)


# --------------------------------------------------------------------------
# Supervisor side
# --------------------------------------------------------------------------


@dataclasses.dataclass
class BoxResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool
    enforcement: dict
    network: dict
    connects: list


def _network_view(pid):
    """Read a process's network namespace from the host side."""
    view = {}
    for name in ("dev", "route", "ipv6_route", "if_inet6"):
        try:
            with open("/proc/%d/net/%s" % (pid, name), encoding="ascii") as handle:
                view[name] = handle.read()
        except FileNotFoundError:
            view[name] = ""
    return summarize_network(view)


def summarize_network(view):
    """Reduce /proc/net text to interfaces, usable routes and packet counters."""
    interfaces, packets = [], 0
    for line in view["dev"].splitlines()[2:]:
        name, _, rest = line.partition(":")
        interfaces.append(name.strip())
        if name.strip() != "lo":
            packets += int(rest.split()[1]) + int(rest.split()[9])
    routes = [line.split()[0] for line in view["route"].splitlines()[1:] if line.strip()]
    for line in view["ipv6_route"].splitlines():
        fields = line.split()
        # A null route on lo is a reject entry, not a way out.
        if fields and fields[-1] != "lo":
            routes.append(fields[-1])
    return {
        "interfaces": sorted(interfaces),
        "non_loopback_routes": sorted(r for r in routes if r != "lo"),
        "non_loopback_packets": packets,
    }


def is_isolated(network):
    return (
        network["interfaces"] == ["lo"]
        and network["non_loopback_routes"] == []
        and network["non_loopback_packets"] == 0
    )


def _verify_enforcement(pid, mode):
    """Check kernel state of the stopped worker instead of trusting its word."""
    with open("/proc/%d/status" % pid, encoding="utf-8") as handle:
        status = dict(
            line.rstrip("\n").split(":\t", 1) for line in handle if ":\t" in line
        )
    namespaces = {
        name: os.readlink("/proc/%d/ns/%s" % (pid, name))
        != os.readlink("/proc/self/ns/" + name)
        for name in ("user", "net", "pid", "ipc", "uts", "mnt")
    }
    facts = {
        "mode": mode,
        "namespaces": namespaces,
        "seccomp_filter": status.get("Seccomp", "").strip() == "2",
        "no_new_privs": status.get("NoNewPrivs", "").strip() == "1",
        "no_capabilities": all(
            int(status[name], 16) == 0 for name in ("CapEff", "CapPrm", "CapInh", "CapAmb")
        ),
        "loopback_up": mode == "netns_lo",
        # The kernel offers no readback. The probe suite checks a canary file.
        "landlock_reported": True,
    }
    required = [namespaces[n] for n in ("user", "net", "pid", "ipc", "uts")]
    required += [facts["seccomp_filter"], facts["no_new_privs"], facts["no_capabilities"]]
    if not all(required):
        raise HarnessRefusal("box_enforcement_incomplete")
    return facts


class _Bridge(threading.Thread):
    """Answer connect() notifications from one box."""

    def __init__(self, listener, ports, unix_paths, substitutes):
        super().__init__(daemon=True)
        self._socket_call = _arch()["socket"]
        self._unix_paths = unix_paths
        self._listener = listener
        self._ports = ports
        self._substitutes = substitutes
        self._stop_read, self._stop_write = os.pipe()
        self.events = []

    def stop(self):
        os.write(self._stop_write, b"x")
        self.join(10)
        for handle in (self._listener, self._stop_read, self._stop_write):
            os.close(handle)

    def run(self):
        poller = select.poll()
        poller.register(self._listener, select.POLLIN)
        poller.register(self._stop_read, select.POLLIN)
        while True:
            for handle, event in poller.poll():
                if handle == self._stop_read:
                    return
                if event & select.POLLIN:
                    self._one()
                elif event & (select.POLLHUP | select.POLLERR):
                    poller.unregister(self._listener)

    def _one(self):
        buffer = bytearray(80)
        try:
            fcntl.ioctl(self._listener, NOTIF_RECV, buffer)
        except OSError:
            return
        ident, pid = struct.unpack_from("<QI", buffer)
        fd, address, length = struct.unpack_from("<QQQ", buffer, 32)
        if struct.unpack_from("<i", buffer, 16)[0] == self._socket_call:
            self._unix_stream(ident, address & 0xFFFFFFFF)
            return
        value, error, flags, family = 0, 0, NOTIF_CONTINUE, "unreadable"
        try:
            family, host, port = self._address(pid, address, length)
            fcntl.ioctl(self._listener, NOTIF_ID_VALID, struct.pack("<Q", ident))
            if family == "unix":
                source, host = self._unix_paths.get(host), ""
                if source is None:
                    # Never continued, so no Unix path reaches the kernel.
                    raise PermissionError(errno.EACCES, "path is not bridged")
            else:
                source = self._source(host, port)
            verdict = "kernel"
            if source is not None:
                verdict, flags = "bridged", 0
                if source == "hang":
                    # Self-test only: leave the caller waiting for its timeout.
                    self.events.append(
                        {"family": family, "host": host, "port": port, "verdict": "hang"}
                    )
                    return
                try:
                    self._substitute(ident, pid, fd & 0xFFFFFFFF, source)
                except (OSError, ValueError, KeyError, HarnessRefusal):
                    # Any fault here must answer the caller, never hang it.
                    verdict, error = "bridge_failed", -errno.ECONNREFUSED
            self.events.append(
                {"family": family, "host": host, "port": port, "verdict": verdict}
            )
        except (OSError, ValueError, struct.error):
            flags, error = 0, -errno.EACCES
            self.events.append(
                {"family": family, "host": "", "port": 0, "verdict": "denied"}
            )
        self._answer(ident, value, error, flags)

    def _answer(self, ident, value, error, flags):
        try:
            fcntl.ioctl(
                self._listener, NOTIF_SEND,
                bytearray(struct.pack("<QqiI", ident, value, error, flags)),
            )
        except OSError:
            pass

    def _unix_stream(self, ident, kind):
        """Return a stream socket without a peer, ready to be swapped by connect()."""
        ours, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with ours:
            peer.close()
            ours.setblocking(not kind & socket.SOCK_NONBLOCK)
            request = struct.pack(
                "<QIIII", ident, ADDFD_SEND, ours.fileno(), 0, kind & socket.SOCK_CLOEXEC
            )
            try:
                fcntl.ioctl(self._listener, NOTIF_ADDFD, request)
            except OSError:
                self._answer(ident, 0, -errno.EACCES, 0)

    @staticmethod
    def _address(pid, address, length):
        size = min(length & 0xFFFFFFFF, 128)
        memory = os.open("/proc/%d/mem" % pid, os.O_RDONLY | os.O_CLOEXEC)
        try:
            raw = os.pread(memory, size, address)
        finally:
            os.close(memory)
        family = struct.unpack_from("<H", raw)[0]
        if family == socket.AF_INET and len(raw) >= 8:
            return "ipv4", socket.inet_ntoa(raw[4:8]), struct.unpack_from(">H", raw, 2)[0]
        if family == socket.AF_INET6 and len(raw) >= 24:
            host = str(ipaddress.IPv6Address(raw[8:24]))
            return "ipv6", host, struct.unpack_from(">H", raw, 2)[0]
        if family == socket.AF_UNIX:
            return "unix", os.fsdecode(raw[2:].split(b"\0", 1)[0]), 0
        return "other", "", 0

    def _source(self, host, port):
        if (host, port) in self._substitutes:
            return self._substitutes[(host, port)]
        if host == "127.0.0.1" and port in self._ports:
            return self._ports[port]
        return None

    def _substitute(self, ident, pid, fd, source):
        with open("/proc/%d/fdinfo/%d" % (pid, fd), encoding="ascii") as handle:
            fields = dict(line.split(":", 1) for line in handle if ":" in line)
        flags = int(fields["flags"].strip(), 8)
        if callable(source):
            sock = source()
        else:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with sock:
            if sock.family != socket.AF_UNIX:
                raise HarnessRefusal("ip_socket_refused")
            sock.settimeout(5)
            if not callable(source):
                sock.connect(source)
            sock.setblocking(not flags & os.O_NONBLOCK)
            request = struct.pack(
                "<QIIII", ident, ADDFD_SETFD, sock.fileno(), fd, flags & os.O_CLOEXEC
            )
            fcntl.ioctl(self._listener, NOTIF_ADDFD, request)


def run_boxed(
    argv, env, cwd, mode, read_only=(), read_write=(), ports=None,
    timeout=60, stdin=b"", unix_paths=None, test_only_substitutes=None,
):
    """Run argv in a fresh box and return what the host side observed.

    ports maps a loopback port number to a Unix socket path outside the box, and
    unix_paths does the same for a Unix socket path as the worker names it.
    """
    if mode not in ("netns_lo", "netns_dark"):
        raise HarnessRefusal("no_usable_box_mode")
    if not os.path.isabs(argv[0]):
        raise HarnessRefusal("relative_worker_path")
    for path in [*(ports or {}).values(), *(unix_paths or {}), *(unix_paths or {}).values()]:
        if not isinstance(path, str) or not os.path.isabs(path):
            raise HarnessRefusal("bridge_target_not_unix_path")
    config = {
        "mode": mode, "argv": list(argv), "env": dict(env), "cwd": cwd,
        "read_only": list(SYSTEM_READ_ONLY) + list(read_only),
        "read_write": list(read_write), "unix_streams": bool(unix_paths),
    }
    ours, theirs = socket.socketpair()
    bridge = None
    timed_out = False
    with ours, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, \
            tempfile.TemporaryFile() as feed:
        feed.write(stdin)
        feed.seek(0)
        with theirs:
            process = subprocess.Popen(
                [PYTHON, "-I", "-S", os.path.abspath(__file__), "--box-init",
                 str(theirs.fileno())],
                env={"PATH": "/usr/bin:/bin"}, stdin=feed, stdout=out, stderr=err,
                pass_fds=[theirs.fileno()], start_new_session=True,
            )
        try:
            ours.settimeout(20)
            ours.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            _send_message(ours, config)
            listener, pid = _receive_listener(ours)
            bridge = _Bridge(listener, dict(ports or {}), dict(unix_paths or {}),
                             dict(test_only_substitutes or {}))
            enforcement = _verify_enforcement(pid, mode)
            network = _network_view(pid)
            if not is_isolated(network):
                raise HarnessRefusal("box_network_not_isolated")
            bridge.start()
            ours.sendall(b"G")
            try:
                process.wait(timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
        except (TimeoutError, ConnectionError):
            raise HarnessRefusal("box_setup_failed") from None
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            if bridge is not None:
                if bridge.is_alive():
                    time.sleep(0.05)
                    bridge.stop()
                elif bridge.ident is None:
                    os.close(bridge._listener)
        out.seek(0)
        err.seek(0)
        return BoxResult(
            process.returncode, out.read(), err.read(), timed_out,
            enforcement, network, bridge.events,
        )


def _receive_listener(control):
    space = socket.CMSG_SPACE(4) + socket.CMSG_SPACE(12)
    data, ancillary, _, _ = control.recvmsg(256, space, socket.MSG_CMSG_CLOEXEC)
    listener = pid = None
    for level, kind, payload in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            listener = struct.unpack_from("i", payload)[0]
        elif level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
            pid = struct.unpack_from("i", payload)[0]
    if data[:1] != b"L" or listener is None or not pid:
        if listener is not None:
            os.close(listener)
        detail = re.sub(rb"[^ -~]", b"", data[1:]).decode("ascii")
        raise HarnessRefusal("box_setup_failed", detail or "no detail")
    return listener, pid


def main(argv):
    if len(argv) == 2 and argv[0] == "--box-init":
        return _box_init(int(argv[1]))
    if argv == ["--lo-up"]:
        try:
            set_loopback_up()
        except OSError as error:
            print("SIOCSIFFLAGS: %s" % error.strerror, file=sys.stderr)
            return 1
        return 0
    if argv == ["--capabilities"]:
        result = probe_capabilities()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["mode"] != "none" else 1
    print("usage: netbox.py --capabilities", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
