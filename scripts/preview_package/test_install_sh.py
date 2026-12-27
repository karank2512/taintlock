#!/usr/bin/env python3
"""Loopback tests for the repository's root install.sh.

    TAINTLOCK_TEST_BIN=/path/to/taintlock python3 -B -I scripts/preview_package/test_install_sh.py

Packs a disposable release from an existing Linux x86_64 binary (default:
target/release/taintlock), serves it on 127.0.0.1 and installs it into disposable homes.
Nothing here compiles, needs an account or leaves the machine: every child gets a proxy
setting that points at a local recorder, so a request to any other host is caught.

A pass says nothing about real download speed, macOS or a signed release.
"""

import gzip
import hashlib
import io
import os
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
INSTALLER = REPO / "install.sh"
BINARY = Path(os.environ.get("TAINTLOCK_TEST_BIN", REPO / "target/release/taintlock"))
VERSION = tomllib.loads((REPO / "Cargo.toml").read_text())["package"]["version"]
TAG = f"v{VERSION}"
SEMVER = VERSION if "-" in VERSION else f"{VERSION}-preview"
ROOT = f"taintlock-{SEMVER}-linux-x86_64-unsigned"
ASSET = f"{ROOT}.tar.gz"
CLEAN_PATH = "/usr/bin:/bin"
# Everything install.sh may call, apart from a downloader and the demo itself.
TOOLS = ["sh", "cat", "uname", "mktemp", "rm", "mkdir", "chmod", "mv", "tar", "gzip", "sha256sum",
         "sed", "grep"]


def fake_binary(demo_exit=0, version=VERSION):
    return (f"#!/bin/sh\ncase $1 in\n--version) echo 'taintlock {version}' ;;\n"
            f"demo) echo FAKE-DEMO; exit {demo_exit} ;;\nesac\n").encode()


def member(name, data=b"", mode=0o644, kind=tarfile.REGTYPE, link=""):
    info = tarfile.TarInfo(name)
    info.type, info.mode, info.linkname, info.size = kind, mode, link, len(data)
    return info, data


def pack(members):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), compresslevel=1, mtime=0)


def release(binary, root=ROOT, extra=()):
    """A tarball laid out the way build_preview_bundle.py lays it out."""
    return pack([
        member(root, mode=0o755, kind=tarfile.DIRTYPE),
        member(f"{root}/taintlock", binary, 0o755),
        member(f"{root}/README.md", b"fixture\n"),
        *extra,
    ])


def sum_line(data, name=ASSET):
    return f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append(self.path)
        if self.path in self.server.stall:
            self.server.stalled.set()
            self.server.release_stall.wait(30)
            return
        if self.path in self.server.redirects:
            self.send_response(302)
            self.send_header("Location", self.server.redirects[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.server.files.get(self.path)
        self.send_response(404 if body is None else 200)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        self.wfile.write(body or b"")

    def do_CONNECT(self):
        self.server.seen.append(f"CONNECT {self.path}")
        self.send_error(403)

    def log_message(self, *_args):
        pass


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, _request, _address):
        pass  # clients that refuse a response hang up early


class InstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BINARY.is_file():
            raise AssertionError(f"no binary at {BINARY}; set TAINTLOCK_TEST_BIN")

    def setUp(self):
        # The demo refuses to work below /tmp or TMPDIR, so the disposable home lives
        # elsewhere and TMPDIR is a sibling of it.
        parent = Path(tempfile.gettempdir()).resolve()
        if parent == Path("/tmp") or Path("/tmp") in parent.parents:
            parent = Path("/var/tmp")
        self.root = Path(tempfile.mkdtemp(prefix="tl-inst-", dir=parent))
        self.addCleanup(shutil.rmtree, self.root)
        self.home = self.root / "home"
        self.tmp = self.root / "tmp"
        self.home.mkdir()
        self.tmp.mkdir()
        self.server = self.serve()
        self.proxy = self.serve()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.dest = self.home / ".local/bin/taintlock"

    def serve(self, context=None):
        server = QuietServer(("127.0.0.1", 0), Handler)
        server.files, server.redirects, server.seen = {}, {}, []
        server.stall, server.stalled = set(), threading.Event()
        server.release_stall = threading.Event()
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.release_stall.set)
        return server

    def publish(self, tarball, checksum=None, asset=ASSET, server=None):
        files = (server or self.server).files
        files[f"/{TAG}/{asset}"] = tarball
        files[f"/{TAG}/{asset}.sha256"] = sum_line(tarball, asset) if checksum is None else checksum

    def env(self, **extra):
        proxy = f"http://127.0.0.1:{self.proxy.server_port}"
        env = {"HOME": str(self.home), "PATH": CLEAN_PATH, "TMPDIR": str(self.tmp),
               "TAINTLOCK_RELEASE_BASE_URL": self.base,
               "http_proxy": proxy, "https_proxy": proxy}
        env.update(extra)
        return {k: v for k, v in env.items() if v is not None}

    def install(self, *args, shell=("sh",), script=INSTALLER, **env):
        return subprocess.run([*shell, str(script), *args], env=self.env(**env), cwd=self.root,
                              text=True, capture_output=True, timeout=120,
                              stdin=subprocess.DEVNULL)

    def stub_path(self, *tools, **scripts):
        """A PATH holding only the named system tools and the given stub scripts."""
        stubs = Path(tempfile.mkdtemp(prefix="stubs-", dir=self.root))
        for tool in tools:
            (stubs / tool).symlink_to(shutil.which(tool, path=CLEAN_PATH))
        for name, text in scripts.items():
            (stubs / name).unlink(missing_ok=True)
            (stubs / name).write_text(f"#!/bin/sh\n{text}\n")
            (stubs / name).chmod(0o755)
        return str(stubs)

    def assert_installed(self, proc, data):
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.dest.read_bytes(), data)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
        self.assertEqual([p.name for p in self.dest.parent.iterdir()], ["taintlock"])
        self.assert_no_leftovers()

    def assert_refused(self, proc, message):
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(message, proc.stderr)
        self.assertEqual(list(self.home.rglob("*")), [], "a refused install wrote to HOME")
        self.assert_no_leftovers()

    def assert_no_leftovers(self):
        self.assertEqual(list(self.tmp.iterdir()), [], "temporary files were left behind")
        self.assertEqual(self.proxy.seen, [], "a request was made to another host")


class HappyPath(InstallTest):
    def test_real_binary_installs_and_runs_the_demo(self):
        data = BINARY.read_bytes()
        self.publish(release(data))
        proc = self.install("--version", TAG)
        self.assert_installed(proc, data)
        arm_a, arm_b = proc.stdout.split("Arm A: trusted source")[1].split(
            "Arm B: untrusted source")
        arm_b = arm_b.split("Reverse order: B first")[0]
        self.assertIn("ALLOWED (exit 0)", arm_a)
        self.assertIn("1 mock receipt(s), 0 pending hold(s)", arm_a)
        self.assertIn("HELD (exit 75)", arm_b)
        self.assertIn("0 mock receipt(s), 1 pending hold(s)", arm_b)
        self.assertIn("the source alone changed the decision", proc.stdout)
        files = [p for p in self.home.rglob("*") if not p.is_dir()]
        self.assertEqual(files, [self.dest], "only the binary may remain in HOME")

    def test_clean_home_wall_clock(self):
        data = BINARY.read_bytes()
        self.publish(release(data))
        for run in range(1, 4):
            self.home = self.root / f"home{run}"
            self.home.mkdir()
            self.dest = self.home / ".local/bin/taintlock"
            start = time.monotonic()
            proc = self.install("--version", TAG)
            seconds = time.monotonic() - start
            self.assert_installed(proc, data)
            self.assertIn("the source alone changed the decision", proc.stdout)
            self.assertLess(seconds, 60)
            print(f"TIMING clean home run {run}: {seconds:.3f}s "
                  "(loopback fetch + verify + unpack + demo; no Internet download)", flush=True)

    def test_no_demo(self):
        data = BINARY.read_bytes()
        self.publish(release(data))
        proc = self.install("--no-demo", TAINTLOCK_VERSION=VERSION)
        self.assert_installed(proc, data)
        self.assertNotIn("Arm A", proc.stdout)
        self.assertIn("taintlock demo", proc.stdout)

    def test_piped_into_sh(self):
        self.publish(release(fake_binary()))
        proc = subprocess.run(["sh", "-s", "--", "--version", TAG], env=self.env(), cwd=self.root,
                              input=INSTALLER.read_text(), text=True, capture_output=True,
                              timeout=60)
        self.assert_installed(proc, fake_binary())
        self.assertIn("FAKE-DEMO", proc.stdout)

    def test_truncated_script_does_nothing(self):
        text = INSTALLER.read_text()
        self.publish(release(fake_binary()))
        for share in (0.5, 0.9, 0.99):
            with self.subTest(share=share):
                subprocess.run(["sh"], env=self.env(), cwd=self.root, text=True,
                               input=text[:int(len(text) * share)], capture_output=True, timeout=60)
                self.assertEqual(self.server.seen, [])
                self.assertEqual(list(self.home.rglob("*")), [])
                self.assert_no_leftovers()

    def test_other_shells(self):
        self.publish(release(fake_binary()))
        for shell in (["bash"], ["bash", "--posix"], ["busybox", "sh"]):
            if not shutil.which(shell[0], path=CLEAN_PATH):
                continue
            with self.subTest(shell=shell):
                self.dest.unlink(missing_ok=True)
                self.assert_installed(self.install("--no-demo", shell=shell), fake_binary())

    def test_wget_and_shasum_without_curl_or_sha256sum(self):
        shasum = shutil.which("shasum", path=CLEAN_PATH)
        if not (shasum and shutil.which("wget", path=CLEAN_PATH)):
            self.skipTest("wget and shasum are needed")
        self.publish(release(fake_binary()))
        path = self.stub_path(*[t for t in TOOLS if t != "sha256sum"], "wget",
                              shasum=f'exec "{shasum}" "$@"')
        self.assert_installed(self.install("--no-demo", PATH=path), fake_binary())

    def test_reinstall_and_upgrade(self):
        self.publish(release(fake_binary()))
        for _ in range(2):
            self.assert_installed(self.install("--no-demo"), fake_binary())
        self.dest.write_bytes(b"an older build")
        self.assert_installed(self.install("--no-demo"), fake_binary())

    def test_custom_directory_and_path_line(self):
        self.publish(release(fake_binary()))
        target = self.root / "it's a $HOME `dir`"
        proc = self.install("--no-demo", TAINTLOCK_INSTALL_DIR=str(target))
        self.dest = target / "taintlock"
        self.assert_installed(proc, fake_binary())
        self.assertEqual(list(self.home.rglob("*")), [])
        line = next(l for l in proc.stdout.splitlines() if l.strip().startswith("export PATH="))
        found = subprocess.run(["sh", "-c", f"{line}\ncommand -v taintlock"], text=True,
                               capture_output=True, env={"PATH": CLEAN_PATH})
        self.assertEqual(found.stdout.strip(), str(self.dest))
        proc = self.install("--no-demo", TAINTLOCK_INSTALL_DIR=str(target),
                            PATH=f"{CLEAN_PATH}:{target}")
        self.assertNotIn("export PATH=", proc.stdout)

    def test_failed_demo_is_reported_and_keeps_the_install(self):
        self.publish(release(fake_binary(demo_exit=7)))
        proc = self.install()
        self.assertEqual(proc.returncode, 7)
        self.assertIn("is installed", proc.stderr)
        self.assertTrue(self.dest.is_file())
        self.assert_no_leftovers()

    def test_macos_arm64_asset_name(self):
        """Name selection only, with a stub uname. Nothing here runs on macOS."""
        root = ROOT.replace("linux-x86_64", "macos-arm64")
        self.publish(release(fake_binary(), root), asset=f"{root}.tar.gz")
        path = self.stub_path(uname='case $1 in -s) echo Darwin ;; -m) echo arm64 ;; esac')
        proc = self.install("--no-demo", PATH=f"{path}:{CLEAN_PATH}")
        self.assert_installed(proc, fake_binary())


class Refusals(InstallTest):
    def test_tampered_tarball(self):
        good = release(BINARY.read_bytes())
        bad = bytearray(good)
        bad[len(bad) // 2] ^= 1
        self.publish(bytes(bad), sum_line(good))
        self.assert_refused(self.install(), "SHA-256 mismatch")

    def test_missing_checksum_or_tarball(self):
        self.publish(release(fake_binary()))
        checksum = self.server.files.pop(f"/{TAG}/{ASSET}.sha256")
        self.assert_refused(self.install(), "could not download")
        self.assertNotIn(f"/{TAG}/{ASSET}", self.server.seen)
        self.server.files = {f"/{TAG}/{ASSET}.sha256": checksum}
        self.assert_refused(self.install(), "could not download")

    def test_malformed_checksum(self):
        tarball = release(fake_binary())
        digest = hashlib.sha256(tarball).hexdigest()
        good = sum_line(tarball)
        for label, text in {
            "empty": b"",
            "digest only": f"{digest}\n".encode(),
            "other file": sum_line(tarball, "other.tar.gz"),
            "path in name": sum_line(tarball, f"../{ASSET}"),
            "short digest": good[1:],
            "long digest": b"0" + good,
            "not hex": b"g" + good[1:],
            "two lines": good + good,
            "leading line": b"note\n" + good,
            "web page": b"<html>not found</html>\n",
        }.items():
            with self.subTest(label):
                self.publish(tarball, text)
                self.assert_refused(self.install(), "malformed checksum")

    def test_unsafe_tarballs(self):
        binary = fake_binary()
        outside = self.root / "evil"
        cases = {
            "parent path": [member("../evil", b"x")],
            "nested parent path": [member(f"{ROOT}/../../evil", b"x")],
            "absolute path": [member(str(outside), b"x")],
            "other directory": [member("elsewhere/file", b"x")],
            "symlink": [member(f"{ROOT}/link", kind=tarfile.SYMTYPE, link="/etc/passwd")],
            "hard link": [member(f"{ROOT}/link", kind=tarfile.LNKTYPE, link=f"{ROOT}/README.md")],
            "fifo": [member(f"{ROOT}/pipe", kind=tarfile.FIFOTYPE)],
            "second binary": [member(f"{ROOT}/taintlock", b"x", 0o755)],
            "newline in name": [member(f"{ROOT}/a\n{ROOT}/b", b"x")],
        }
        tarballs = {k: release(binary, extra=v) for k, v in cases.items()}
        head = member(ROOT, mode=0o755, kind=tarfile.DIRTYPE)
        tarballs["binary is a symlink"] = pack(
            [head, member(f"{ROOT}/taintlock", kind=tarfile.SYMTYPE, link="/bin/sh")])
        tarballs["binary is a directory"] = pack(
            [head, member(f"{ROOT}/taintlock", kind=tarfile.DIRTYPE)])
        tarballs["no binary"] = pack([head])
        tarballs["not a tarball"] = b"plain text"
        for label, tarball in tarballs.items():
            with self.subTest(label):
                self.publish(tarball)
                self.assert_refused(self.install(), "unsafe or unexpected archive")
                self.assertFalse(outside.exists())

    def test_unsupported_platforms(self):
        self.publish(release(fake_binary()))
        for system, machine in (("Linux", "aarch64"), ("Darwin", "x86_64"), ("FreeBSD", "amd64"),
                                ("MINGW64_NT-10.0", "x86_64")):
            with self.subTest(system=system, machine=machine):
                path = self.stub_path(
                    uname=f"case $1 in -s) echo {system} ;; -m) echo {machine} ;; esac")
                proc = self.install(PATH=f"{path}:{CLEAN_PATH}")
                self.assert_refused(proc, f"unsupported platform {system}/{machine}")
        self.assertEqual(self.server.seen, [])

    def test_unsafe_base_urls(self):
        port = self.server.server_port
        for url in ("http://example.com/releases", f"http://127.0.0.1.example.com:{port}",
                    f"http://127.0.0.1@example.com:{port}", f"http://localhost:{port}@example.com",
                    f"http://localhost.example.com:{port}", f"http://127.0.0.1:{port}x",
                    "ftp://127.0.0.1", "file:///etc", "https://", "https://user:pw@example.com",
                    "https://example.com/?q=", "https://example.com/a b", "example.com", "-o/x"):
            with self.subTest(url):
                self.assert_refused(self.install(TAINTLOCK_RELEASE_BASE_URL=url),
                                    "TAINTLOCK_RELEASE_BASE_URL")

    def test_loopback_http_does_not_follow_redirects(self):
        self.publish(release(fake_binary()))
        other = self.serve()
        self.publish(release(fake_binary()), server=other)
        path = f"/{TAG}/{ASSET}.sha256"
        self.server.redirects[path] = f"http://127.0.0.1:{other.server_port}{path}"
        for name, tools in self.downloaders():
            with self.subTest(name):
                self.assert_refused(self.install("--no-demo", PATH=tools), "could not download")
        self.assertEqual(other.seen, [])

    def downloaders(self):
        return [(name, self.stub_path(*TOOLS, name)) for name in ("curl", "wget")
                if shutil.which(name, path=CLEAN_PATH)]

    def test_https_never_downgrades(self):
        """HTTPS works, follows HTTPS redirects and refuses a redirect to plain HTTP."""
        if not shutil.which("openssl", path=CLEAN_PATH):
            self.skipTest("openssl is needed for a throwaway certificate")
        cert, key = self.root / "cert", self.root / "key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        tls = self.serve(context)
        secure = f"https://127.0.0.1:{tls.server_port}"
        wgetrc = self.root / "wgetrc"
        wgetrc.write_text(f"ca_certificate = {cert}\n")
        self.publish(release(fake_binary()))
        self.publish(release(fake_binary()), server=tls)
        tls.files[f"/moved/{ASSET}"] = tls.files.pop(f"/{TAG}/{ASSET}")
        for name, tools in self.downloaders():
            trust = {"PATH": tools, "TAINTLOCK_RELEASE_BASE_URL": secure, "no_proxy": "127.0.0.1",
                     "CURL_CA_BUNDLE": str(cert), "WGETRC": str(wgetrc)}
            with self.subTest(name, redirect="http"):
                tls.redirects[f"/{TAG}/{ASSET}"] = f"{self.base}/{TAG}/{ASSET}"
                self.assert_refused(self.install("--no-demo", **trust), "could not download")
            with self.subTest(name, redirect="https"):
                tls.redirects[f"/{TAG}/{ASSET}"] = f"{secure}/moved/{ASSET}"
                self.assert_installed(self.install("--no-demo", **trust), fake_binary())
                shutil.rmtree(self.home)
                self.home.mkdir()
            with self.subTest(name, certificate="untrusted"):
                trust.update(CURL_CA_BUNDLE=None, WGETRC=None)
                self.assert_refused(self.install("--no-demo", **trust), "could not download")

    def test_no_published_release(self):
        proc = self.install(TAINTLOCK_RELEASE_BASE_URL=None)
        self.assert_refused(proc, "no published release")

    def test_default_url_is_the_project_over_https(self):
        """The local recorder stands in for the proxy and refuses the tunnel."""
        for _name, tools in self.downloaders():
            proc = self.install("--version", TAG, TAINTLOCK_RELEASE_BASE_URL=None, PATH=tools)
            self.assertEqual(set(self.proxy.seen), {"CONNECT github.com:443"})
            self.proxy.seen.clear()
            self.assert_refused(proc, "could not download")
            self.assertIn(f"https://github.com/karank2512/taintlock/releases/download/{TAG}/",
                          proc.stderr)

    def test_bad_arguments(self):
        for args in (["--version", "../x"], ["--version", "v1"], ["--version", "latest"],
                     ["--version", "1.2.3/../.."], ["--version", "1.2.3\n4"], ["--version", ""],
                     ["--version"], ["--bogus"]):
            with self.subTest(args=args):
                self.assert_refused(self.install(*args), "install.sh: ")
        self.assert_refused(self.install(HOME=None), "HOME is unset")
        self.assert_refused(self.install(TAINTLOCK_INSTALL_DIR="relative/dir"), "absolute path")
        self.assert_refused(self.install(TAINTLOCK_INSTALL_DIR="/a:b"), "absolute path")
        self.assertEqual(self.server.seen, [])

    def test_missing_downloader(self):
        self.assert_refused(self.install(PATH=self.stub_path(*TOOLS)), "curl or wget")

    def test_binary_that_does_not_run_or_match_keeps_the_old_one(self):
        self.dest.parent.mkdir(parents=True)
        self.dest.write_bytes(b"old")
        for label, binary in {
            "loader error": b"#!/bin/sh\necho 'GLIBC_2.39 not found' >&2\nexit 1\n",
            "other version": fake_binary(version="9.9.9"),
        }.items():
            with self.subTest(label):
                self.publish(release(binary))
                proc = self.install()
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("nothing was installed", proc.stderr)
                if label == "loader error":
                    self.assertIn("GLIBC_2.39 not found", proc.stderr)
                self.assertEqual(self.dest.read_bytes(), b"old")
                self.assertEqual(len(list(self.dest.parent.iterdir())), 1)
                self.assert_no_leftovers()

    def test_destination_that_is_not_a_file(self):
        self.publish(release(fake_binary()))
        self.dest.parent.mkdir(parents=True)
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        self.dest.symlink_to(elsewhere)
        proc = self.install()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not a regular file", proc.stderr)
        self.assertTrue(self.dest.is_symlink())
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assert_no_leftovers()

    def test_interrupt_leaves_nothing(self):
        self.publish(release(fake_binary()))
        self.server.stall.add(f"/{TAG}/{ASSET}")
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig):
                self.server.stalled.clear()
                proc = subprocess.Popen(["sh", str(INSTALLER)], env=self.env(), cwd=self.root,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                        start_new_session=True)
                self.assertTrue(self.server.stalled.wait(20))
                os.killpg(proc.pid, sig)
                _out, err = proc.communicate(timeout=20)
                self.assertNotEqual(proc.returncode, 0, err)
                self.assertEqual(list(self.home.rglob("*")), [])
                self.assert_no_leftovers()


class Script(unittest.TestCase):
    def test_syntax_mode_and_help(self):
        self.assertEqual(stat.S_IMODE(INSTALLER.stat().st_mode) & 0o111, 0o111)
        for shell in ("sh", "bash"):
            subprocess.run([shell, "-n", str(INSTALLER)], check=True)
        proc = subprocess.run(["sh", str(INSTALLER), "--help"], text=True, capture_output=True,
                              env={"PATH": CLEAN_PATH})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for word in ("--version", "--no-demo", "TAINTLOCK_INSTALL_DIR", "UNSIGNED"):
            self.assertIn(word, proc.stdout)


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    unittest.main(verbosity=2)
