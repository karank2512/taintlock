#!/usr/bin/env python3
"""Offline tests for the preview bundle on Linux x86_64 and macOS arm64.

    python3 -B -I scripts/preview_package/test_preview_bundle_builder.py

Needs no Rust and no network. Binaries, `otool` output and the host's name are stand-ins, so a
pass shows that names, formats and refusals agree with both installers. It is not evidence that a
bundle was built or installed on a Mac.
"""

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
ROOT_INSTALLER = REPO / "install.sh"
CLEAN_PATH = "/usr/bin:/bin"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
EPOCH = 1_700_000_000
LINUX, MACOS = ("Linux", "x86_64"), ("Darwin", "arm64")
ABI = {LINUX: {"glibc_floor": "2.39"}, MACOS: {"macos_minos": "11.0", "macos_sdk": "26.1"}}
# Everything the bundle scripts and the root installer may call, apart from a hash tool.
TOOLS = ["sh", "cat", "mktemp", "rm", "rmdir", "mkdir", "chmod", "mv", "cp", "tar", "gzip", "sed",
         "grep", "head", "dirname"]

OTOOL_L = """/build/taintlock:
\t/System/Library/Frameworks/Security.framework/Versions/A/Security (compatibility version 1.0.0, current version 61901.0.0)
\t/usr/lib/libiconv.2.dylib (compatibility version 7.0.0, current version 7.0.0)
\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1356.0.0)
"""
OTOOL_BUILD = """/build/taintlock:
Load command 0
      cmd LC_SEGMENT_64
  cmdsize 72
  segname __PAGEZERO
Load command 9
      cmd LC_BUILD_VERSION
  cmdsize 32
 platform 1
    minos 11.0
      sdk 26.1
   ntools 1
     tool 3
  version 1221.4
Load command 10
      cmd LC_SOURCE_VERSION
  cmdsize 16
  version 0.0
"""


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load("build_preview_bundle")
verifier = load("verify_clean_install")


def on(host):
    """Make both scripts believe they run on this (system, machine)."""
    return mock.patch.multiple("platform", system=lambda: host[0], machine=lambda: host[1])


def script_binary(version="0.1.0"):
    """Runs anywhere, unlike a real binary of the other platform."""
    return (f"#!/bin/sh\n# GLIBC_2.17 GLIBC_2.39\n[ \"$1\" = --version ] || exit 9\n"
            f"echo 'taintlock {version}'\n").encode()


def mach_o(minos=(11, 0, 0), sdk=(26, 1, 0), cpu=0x0100000C, target=1):
    """The header and the only load commands that the verifier reads."""
    commands = [struct.pack("<2I8x", 0x1B, 16),
                struct.pack("<6I", 0x32, 24, target, *(a << 16 | b << 8 | c for a, b, c in
                                                       (minos, sdk)), 0)]
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 2, len(commands), sum(map(len, commands)), 0, 0)
    return header + b"".join(commands)


def assemble(host, version="0.1.0", binary=None):
    label, target = builder.PLATFORMS[host]
    _id, members, tarball = builder.assemble(
        label, target, version, COMMIT, EPOCH, ABI[host], binary or script_binary(version),
        b"fixture notices\n")
    return f"{builder.bundle_root(version, label)}.tar.gz", members, tarball


class Names(unittest.TestCase):
    def test_supported_hosts(self):
        for host, expected in ((LINUX, ("linux-x86_64", "x86_64-unknown-linux-gnu")),
                               (MACOS, ("macos-arm64", "aarch64-apple-darwin"))):
            with self.subTest(host), on(host):
                self.assertEqual(builder.host_platform(), expected)
                self.assertEqual(verifier.host_platform(), expected)

    def test_other_hosts_are_refused(self):
        for host in (("Linux", "aarch64"), ("Darwin", "x86_64"), ("Windows", "AMD64")):
            with self.subTest(host), on(host):
                with self.assertRaisesRegex(SystemExit, "unsupported platform"):
                    builder.host_platform()
                with self.assertRaisesRegex(SystemExit, "Linux x86_64 and macOS arm64 only"):
                    verifier.host_platform()

    def test_release_names(self):
        for version, host, root in (
            ("0.1.0", LINUX, "taintlock-0.1.0-preview-linux-x86_64-unsigned"),
            ("0.1.0", MACOS, "taintlock-0.1.0-preview-macos-arm64-unsigned"),
            ("0.1.0-rc.1", LINUX, "taintlock-0.1.0-rc.1-linux-x86_64-unsigned"),
            ("0.1.0-rc.1", MACOS, "taintlock-0.1.0-rc.1-macos-arm64-unsigned"),
        ):
            with self.subTest(root):
                name, _members, tarball = assemble(host, version)
                self.assertEqual(name, f"{root}.tar.gz")
                with tarfile.open(fileobj=io.BytesIO(tarball)) as tar:
                    self.assertEqual(tar.getnames()[0], root)
                    self.assertIn(f"{root}/taintlock", tar.getnames())

    def test_deployment_target_is_fixed_on_macos_and_absent_on_linux(self):
        with mock.patch.dict(os.environ, {"MACOSX_DEPLOYMENT_TARGET": "99.0", "RUSTFLAGS": "-x"}):
            linux = builder.cargo_env("/t", "x86_64-unknown-linux-gnu")
            macos = builder.cargo_env("/t", "aarch64-apple-darwin")
        self.assertNotIn("MACOSX_DEPLOYMENT_TARGET", linux)
        self.assertEqual(macos["MACOSX_DEPLOYMENT_TARGET"], "11.0")
        self.assertNotIn("RUSTFLAGS", macos)


class MacBinary(unittest.TestCase):
    def test_system_libraries_are_accepted(self):
        self.assertEqual(builder.macos_libraries(OTOOL_L), [
            "/System/Library/Frameworks/Security.framework/Versions/A/Security",
            "/usr/lib/libSystem.B.dylib", "/usr/lib/libiconv.2.dylib"])

    def test_other_libraries_are_refused(self):
        for name in ("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "/usr/local/lib/libz.1.dylib",
                     "@rpath/libfoo.dylib", "@executable_path/libfoo.dylib", "libfoo.dylib",
                     "/usr/lib/../local/lib/libfoo.dylib", "/Users/fixture/lib with space.dylib"):
            for suffix in (" (compatibility version 1.0.0, current version 1.0.0)",
                           " (compatibility version 1.0.0, current version 1.0.0, weak)", ""):
                with self.subTest(name + suffix):
                    with self.assertRaisesRegex(SystemExit, "not part of macOS") as caught:
                        builder.macos_libraries(f"{OTOOL_L}\t{name}{suffix}\n")
                    self.assertIn(name, str(caught.exception))

    def test_no_library_is_an_error(self):
        with self.assertRaisesRegex(SystemExit, "no shared library"):
            builder.macos_libraries("/build/taintlock:\n")

    def test_build_version(self):
        expected = {"macos_minos": "11.0", "macos_sdk": "26.1"}
        self.assertEqual(builder.macos_build_version(OTOOL_BUILD), expected)
        vtool = OTOOL_BUILD.replace("platform 1\n", "platform MACOS\n").replace("tool 3", "tool LD")
        self.assertEqual(builder.macos_build_version(vtool), expected)
        patch = OTOOL_BUILD.replace("minos 11.0", "minos 13.3.1")
        self.assertEqual(builder.macos_build_version(patch)["macos_minos"], "13.3.1")

    def test_absent_or_wrong_build_version(self):
        self.assertIsNone(builder.macos_build_version(
            OTOOL_BUILD.replace("LC_BUILD_VERSION", "LC_OTHER")))
        for text in (OTOOL_BUILD.replace("platform 1\n", "platform 2\n"), OTOOL_BUILD * 2,
                     OTOOL_BUILD.replace("sdk 26.1", "sdk n/a"),
                     OTOOL_BUILD.replace("    minos 11.0\n", "")):
            with self.subTest(text[-60:]), self.assertRaises(SystemExit):
                builder.macos_build_version(text)

    def test_vtool_is_only_a_fallback(self):
        calls = []

        def run(cmd, **_kwargs):
            calls.append(cmd[:2])
            return {"-L": OTOOL_L, "-l": otool, "-show-build": OTOOL_BUILD}[cmd[1]]

        for otool, tools in ((OTOOL_BUILD, 2), ("", 3)):
            calls.clear()
            with mock.patch.object(builder, "run", run):
                versions, libraries = builder.inspect_macos(Path("/build/taintlock"))
            self.assertEqual((versions, len(libraries)), (ABI[MACOS], 3))
            self.assertEqual(calls, [["otool", "-L"], ["otool", "-l"],
                                     ["vtool", "-show-build"]][:tools])

    def test_verifier_reads_the_header_itself(self):
        with on(MACOS):
            self.assertEqual(verifier.platform_floor(mach_o()), ABI[MACOS])
            self.assertEqual(verifier.platform_floor(mach_o(minos=(13, 3, 1)))["macos_minos"],
                             "13.3.1")
            for wrong in (mach_o(cpu=0x01000007), mach_o(target=2), b"\x7fELF" + bytes(60)):
                with self.assertRaises(verifier.CheckFailed):
                    verifier.platform_floor(wrong)


class Tarball(unittest.TestCase):
    def test_contents_and_metadata(self):
        for host in (LINUX, MACOS):
            with self.subTest(host):
                name, members, data = assemble(host)
                self.assertEqual(data, assemble(host)[2], "the tarball is not deterministic")
                self.assertEqual(data[4:8], bytes(4), "gzip records a time")
                raw = gzip.decompress(data)
                self.assertEqual(raw[257:265], b"ustar\x0000")
                root = name.removesuffix(".tar.gz")
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                    entries = tar.getmembers()
                    files = {m.name: tar.extractfile(m).read() for m in entries if m.isreg()}
                self.assertEqual([m.name for m in entries],
                                 [root, *(f"{root}/{n}" for n in sorted(verifier.BUNDLE_FILES))])
                for m in entries:
                    self.assertEqual((m.mtime, m.uid, m.gid, m.uname, m.gname),
                                     (EPOCH, 0, 0, "", ""))
                    program = m.isdir() or m.name.endswith(("/taintlock", ".sh"))
                    self.assertEqual(m.mode, 0o755 if program else 0o644, m.name)
                sums = "".join(f"{hashlib.sha256(files[f'{root}/{n}']).hexdigest()}  {n}\n"
                               for n in sorted(verifier.BUNDLE_FILES - {"SHA256SUMS"}))
                self.assertEqual(files[f"{root}/SHA256SUMS"].decode(), sums)
                self.assertEqual(set(members), verifier.BUNDLE_FILES)

    def test_bundle_info(self):
        common = f"product=taintlock\ncargo_version=0.1.0\ncandidate_id=taintlock-0.1.0-preview+g{COMMIT[:12]}"
        for host, rest in (
            (LINUX, ".linux-x86_64.unsigned\nsource_commit={}\ntarget=x86_64-unknown-linux-gnu\n"
                    "glibc_floor=2.39\nsigned=no\n"),
            (MACOS, ".macos-arm64.unsigned\nsource_commit={}\ntarget=aarch64-apple-darwin\n"
                    "macos_minos=11.0\nmacos_sdk=26.1\nsigned=no\n"),
        ):
            with self.subTest(host):
                info = assemble(host)[1]["BUNDLE-INFO"][1].decode()
                self.assertEqual(info, common + rest.format(COMMIT))


class WholeBuild(unittest.TestCase):
    """main() with the compiler and git replaced, then the verifier's own bundle checks."""

    def build(self, host, out_dir, binary):
        def run(cmd, **_kwargs):
            if cmd[0] == "git":
                return {"status": "", "rev-parse": COMMIT, "show": str(EPOCH)}[cmd[1]]
            if cmd[0] == "otool":
                return {"-L": OTOOL_L, "-l": OTOOL_BUILD}[cmd[1]]
            if cmd[0] == "objdump":
                return "0000 DF *UND* 0000 (GLIBC_2.17) read\n0000 DF *UND* 0000 (GLIBC_2.39) pidfd"
            if cmd[0] == "ldd":
                return "\tlinux-vdso.so.1 (0x01)\n\tlibc.so.6 => /lib/libc.so.6 (0x02)"
            self.assertEqual(cmd, ["/build/taintlock", "--version"])
            return "taintlock 0.1.0"

        target = builder.PLATFORMS[host][1]
        with on(host), mock.patch.object(builder, "run", run), \
                mock.patch.object(builder, "build_binary",
                                  return_value=(Path("/build/taintlock"), binary, {})) as build, \
                mock.patch.object(builder, "third_party_notices", return_value=b"n\n") as notices, \
                mock.patch.object(builder.tomllib, "loads",
                                  return_value={"package": {"version": "0.1.0"}}), \
                mock.patch.object(sys, "argv", ["build", "--out-dir", str(out_dir)]), \
                contextlib.redirect_stdout(io.StringIO()):
            builder.main()
        self.assertEqual((build.call_args.args[1], notices.call_args.args[1]), (target, target))

    def test_outputs_pass_the_verifier(self):
        for host, binary, facts in (
            (LINUX, script_binary(), {"os": "linux", "arch": "x86_64"}),
            (MACOS, mach_o(), {"os": "macos", "arch": "arm64"}),
        ):
            with self.subTest(host), tempfile.TemporaryDirectory() as tmp:
                label, target = builder.PLATFORMS[host]
                out = Path(tmp) / "out"
                self.build(host, out, binary)
                name = f"taintlock-0.1.0-preview-{label}-unsigned.tar.gz"
                self.assertEqual(sorted(p.name for p in out.iterdir()),
                                 ["candidate-manifest.json", name, f"{name}.sha256"])
                digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
                self.assertEqual((out / f"{name}.sha256").read_bytes(),
                                 f"{digest}  {name}\n".encode())
                with on(host):
                    tarball, manifest, *_ = verifier.check_bundle(out)
                    verifier.extract(tarball, manifest, Path(tmp) / "x")
                described = manifest["platform"]
                host_facts = described.pop("build_host")
                self.assertEqual(described, {**facts, "target": target, **ABI[host]})
                self.assertEqual("macos" in host_facts, host == MACOS)
                self.assertEqual({v["status"] for v in manifest["verification_scope"].values()},
                                 {"not_run", "unverified"})
                other = LINUX if host == MACOS else MACOS
                with on(other), self.assertRaisesRegex(verifier.CheckFailed, "this host needs"):
                    verifier.check_bundle(out)

    def test_verifier_notices_a_wrong_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            self.build(MACOS, out, mach_o(minos=(15, 0, 0)))
            with on(MACOS):
                tarball, manifest, *_ = verifier.check_bundle(out)
                with self.assertRaisesRegex(verifier.CheckFailed, "macos_minos mismatch"):
                    verifier.extract(tarball, manifest, Path(tmp) / "x")


class Installers(unittest.TestCase):
    """The shell scripts, run with a stub uname and a PATH of named tools only."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="tl-bundle-")).resolve()
        self.addCleanup(shutil.rmtree, self.root)
        self.home = self.root / "home"
        self.tmp = self.root / "tmp"
        self.home.mkdir()
        self.tmp.mkdir()
        self.dest = self.home / ".local/bin/taintlock"
        self.log = self.root / "hash-calls"

    def path(self, host, hasher, **scripts):
        """`hasher` is the one hash tool on PATH. It takes only the arguments every system has."""
        stubs = Path(tempfile.mkdtemp(prefix="stubs-", dir=self.root))
        for tool in TOOLS:
            (stubs / tool).symlink_to(shutil.which(tool, path=CLEAN_PATH))
        scripts["uname"] = f"case $1 in -s) echo {host[0]} ;; -m) echo {host[1]} ;; esac"
        if hasher:
            real = (shutil.which(hasher, path=CLEAN_PATH)
                    or shutil.which("shasum" if hasher == "sha256sum" else "sha256sum"))
            allowed = "" if hasher == "sha256sum" else "-a 256"
            scripts[hasher] = (f'[ "$*" = "{allowed}" ] || exit 64\necho {hasher} >>"{self.log}"\n'
                               f'exec "{real}"' + (" -a 256" if real.endswith("shasum") else ""))
        for name, text in scripts.items():
            (stubs / name).write_text(f"#!/bin/sh\n{text}\n")
            (stubs / name).chmod(0o755)
        return str(stubs)

    def sh(self, script, path, *args, **env):
        return subprocess.run([shutil.which("sh", path=CLEAN_PATH), str(script), *args],
                              env={"HOME": str(self.home), "TMPDIR": str(self.tmp), "PATH": path,
                                   **env},
                              cwd=self.root, text=True, capture_output=True, timeout=60,
                              stdin=subprocess.DEVNULL)

    def unpack(self, host, **kwargs):
        name, _members, tarball = assemble(host, **kwargs)
        dest = Path(tempfile.mkdtemp(prefix="bundle-", dir=self.root))
        with tarfile.open(fileobj=io.BytesIO(tarball)) as tar:
            tar.extractall(dest, filter="data")
        return dest / name.removesuffix(".tar.gz")

    def assert_refused(self, proc, message):
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn(message, proc.stderr)
        self.assertEqual(list(self.home.rglob("*")), [], "a refused install wrote to HOME")

    def test_syntax(self):
        for script in (ROOT_INSTALLER, HERE / "install.sh", HERE / "uninstall.sh"):
            for shell in (["sh"], ["bash", "--posix"], ["busybox", "sh"]):
                if shutil.which(shell[0], path=CLEAN_PATH):
                    with self.subTest(script=script.name, shell=shell):
                        subprocess.run([*shell, "-n", str(script)], check=True)

    def test_install_and_uninstall_with_either_hash_tool(self):
        for host in (LINUX, MACOS):
            for hasher in ("sha256sum", "shasum"):
                with self.subTest(host=host, hasher=hasher):
                    bundle, path = self.unpack(host), self.path(host, hasher)
                    proc = self.sh(bundle / "install.sh", path)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertIn("UNSIGNED", proc.stdout)
                    self.assertEqual(self.dest.read_bytes(), script_binary())
                    self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o755)
                    self.dest.write_bytes(b"changed")
                    refused = self.sh(bundle / "uninstall.sh", path)
                    self.assertIn("changed since installation", refused.stderr)
                    self.dest.write_bytes(script_binary())
                    self.log.unlink()
                    proc = self.sh(bundle / "uninstall.sh", path)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(self.log.read_text(), f"{hasher}\n")
                    self.assertEqual(list(self.home.rglob("*")), [])

    def test_no_hash_tool(self):
        for host in (LINUX, MACOS):
            with self.subTest(host):
                proc = self.sh(self.unpack(host) / "install.sh", self.path(host, None))
                self.assert_refused(proc, "sha256sum or shasum is required")

    def test_wrong_or_unknown_platform(self):
        for built, host in ((LINUX, MACOS), (MACOS, LINUX)):
            with self.subTest(built=built, host=host):
                proc = self.sh(self.unpack(built) / "install.sh", self.path(host, "shasum"))
                self.assert_refused(proc, f"this bundle is for {builder.PLATFORMS[built][1]}")
                self.assertIn("/".join(host), proc.stderr)
        for host in (("Linux", "aarch64"), ("Darwin", "x86_64"), ("FreeBSD", "amd64")):
            with self.subTest(host=host):
                proc = self.sh(self.unpack(LINUX) / "install.sh", self.path(host, "shasum"))
                self.assert_refused(proc, f"unsupported platform {'/'.join(host)}")

    def test_checksums_must_cover_and_match_every_file(self):
        def rewrite(change):
            return lambda b: (b / "SHA256SUMS").write_text(change((b / "SHA256SUMS").read_text()))

        def add_extra(bundle):
            extra = bundle / "EXTRA.txt"
            extra.write_text("extra\n")
            digest = hashlib.sha256(extra.read_bytes()).hexdigest()
            with (bundle / "SHA256SUMS").open("a") as fh:
                fh.write(f"{digest}  EXTRA.txt\n")

        def duplicate_row(name):
            def _damage(bundle):
                text = (bundle / "SHA256SUMS").read_text()
                row = next(line for line in text.splitlines(keepends=True) if line.endswith(f"  {name}\n"))
                (bundle / "SHA256SUMS").write_text(text + row)
            return _damage

        def symlink_sums(dangling):
            def _damage(bundle):
                sums = bundle / "SHA256SUMS"
                target = bundle / "SHA256SUMS.real"
                if dangling:
                    sums.unlink()
                    sums.symlink_to("SHA256SUMS.missing")
                else:
                    sums.rename(target)
                    sums.symlink_to(target.name)
            return _damage

        def embed_nul(bundle):
            sums = bundle / "SHA256SUMS"
            raw = sums.read_bytes()
            mutated = raw.replace(b"BUNDLE-INFO", b"BUNDLE-\x00INFO", 1)
            self.assertNotEqual(mutated, raw)
            sums.write_bytes(mutated)

        expected_entries = (
            "BUNDLE-INFO",
            "LICENSE",
            "README.md",
            "THIRD_PARTY_NOTICES.txt",
            "install.sh",
            "taintlock",
            "uninstall.sh",
        )
        cases = {
            "binary": lambda b: (b / "taintlock").write_bytes(script_binary() + b"#"),
            "last file": lambda b: (b / "uninstall.sh").write_text("x"),
            "missing file": lambda b: (b / "LICENSE").unlink(),
            "note": rewrite(lambda t: t + "note\n"),
            "blank line": rewrite(lambda t: t + "\n"),
            "last line without a newline": rewrite(lambda t: t + "0" * 64 + "  LICENSE"),
            "valid file missing trailing newline": rewrite(lambda t: t.rstrip("\n")),
            "one space": rewrite(lambda t: t.replace("  LICENSE", " LICENSE")),
            "empty": rewrite(lambda t: ""),
            "duplicate BUNDLE-INFO": duplicate_row("BUNDLE-INFO"),
            "duplicate binary": duplicate_row("taintlock"),
            "unexpected extra entry": add_extra,
            "symlinked SHA256SUMS": symlink_sums(False),
            "dangling SHA256SUMS": symlink_sums(True),
            "embedded NUL byte in SHA256SUMS": embed_nul,
            **{
                f"{entry} not listed": rewrite(
                    lambda t, entry=entry: re.sub(rf"(?m)^.*  {re.escape(entry)}\n", "", t)
                )
                for entry in expected_entries
            },
        }
        for host in (LINUX, MACOS):
            path = self.path(host, "shasum" if host == MACOS else "sha256sum")
            for label, damage in cases.items():
                with self.subTest(label, host=host):
                    bundle = self.unpack(host)
                    damage(bundle)
                    self.assert_refused(self.sh(bundle / "install.sh", path),
                                        "nothing was installed")

    def test_binary_that_does_not_run_names_the_requirement(self):
        for host, needs in ((LINUX, "glibc 2.39 or newer"), (MACOS, "macOS 11.0 or newer")):
            with self.subTest(host):
                bundle = self.unpack(host, binary=b"#!/bin/sh\nexit 1\n")
                proc = self.sh(bundle / "install.sh", self.path(host, "shasum"))
                self.assert_refused(proc, needs)

    def test_root_installer_accepts_the_asset(self):
        """The real script, with a stub curl that hands out the builder's files."""
        curl = (f'while [ $# -gt 1 ]; do case $1 in -D) headers=$2; shift ;; -o) out=$2; shift ;; '
                f'esac; shift; done\nfile="{self.root}/release/${{1##*/releases/download/}}"\n'
                '[ -f "$file" ] || exit 22\nprintf "HTTP/1.1 200 OK\\r\\n\\r\\n" >"$headers"\n'
                'cat "$file" >"$out"')
        for version in ("0.1.0", "0.1.0-rc.1"):
            release = self.root / "release" / f"v{version}"
            release.mkdir(parents=True)
            for host, hasher in ((LINUX, "sha256sum"), (MACOS, "shasum")):
                with self.subTest(version=version, host=host):
                    name, _members, tarball = assemble(host, version)
                    path = self.path(host, hasher, curl=curl)
                    args = (ROOT_INSTALLER, path, "--no-demo", "--version", f"v{version}")
                    self.assertIn(f"/v{version}/{name}.sha256", self.sh(*args).stderr)
                    digest = hashlib.sha256(tarball).hexdigest()
                    (release / name).write_bytes(tarball)
                    (release / f"{name}.sha256").write_text(builder.checksum_line(digest, name))
                    proc = self.sh(*args)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(self.dest.read_bytes(), script_binary(version))
                    self.assertEqual(list(self.tmp.iterdir()), [])
                    shutil.rmtree(self.home / ".local")


def markdown_links(text):
    """Every link target in the text, including those of images and links inside a label."""
    return [target for _image, label, link in builder.MARKDOWN_LINK.findall(text)
            for target in (*markdown_links(label), link)]


def linked_images(text):
    """An (image, destination) pair for every link whose whole label is one image with alt text."""
    pairs = []
    for image, label, link in builder.MARKDOWN_LINK.findall(text):
        inner = builder.MARKDOWN_LINK.fullmatch(label)
        if not image and inner and inner[1] == "!" and inner[2].strip():
            pairs.append((inner[3], link))
    return pairs


# The launch poster and its caption sit between these two paragraphs of the README.
BEFORE_LAUNCH = "At an interactive prompt, you can still allow a write or clear the session's mark."
AFTER_LAUNCH = "**An agent reads a poisoned issue."
# A whole HTML comment or fenced code block, whichever starts first. A comment that starts inside
# a line has to end there too, because a fence below that line would still open.
CLOSED_BLOCK = re.compile(
    r"^ {0,3}<!--.*?-->|<!--[^\n]*?-->|^ {0,3}(?P<fence>(?P<mark>[`~])(?P=mark){2,})(?!(?P=mark))[^`\n]*\n"
    r"(?:.*?\n)?? {0,3}(?P=fence)(?P=mark)*[ \t]*$", re.MULTILINE | re.DOTALL)
# An escaped character, a code span, or backticks that open no span.
NOT_MARKUP = re.compile(r"\\.|(`+)(?!`).*?(?<!`)\1(?!`)|`+")


class BundledReadme(unittest.TestCase):
    def check_repository_link(self, link):
        """Whether the link shows a file or directory of this repository. If it does, it has to
        be pinned to COMMIT and exist. Links to other sites are not checked."""
        prefix = f"{builder.REPOSITORY_URL}/"
        if not link.startswith(prefix):
            return False
        view, _, rest = link.removeprefix(prefix).partition("/")
        if view not in ("blob", "tree", "raw"):
            return False
        self.assertTrue(rest.startswith(f"{COMMIT}/"), f"not pinned to {COMMIT}: {link}")
        path = REPO / rest.removeprefix(f"{COMMIT}/").partition("#")[0]
        self.assertEqual(path.is_dir(), view == "tree")
        self.assertTrue(path.exists())
        return True

    def check_launch_video_block(self, text, poster_url, video_url):
        """The reader sees the poster, linked to the video, and a caption that links there too.
        Accepts only the plain layout the README uses, so it needs no Markdown parser."""
        head, *rest = text.split(f"\n\n{BEFORE_LAUNCH}\n\n")
        self.assertEqual(len(rest), 1, "introduction not found once")
        self.assertNotRegex(CLOSED_BLOCK.sub("", head), r"(?m)<!--|^ {0,3}(?:```|~~~)",
                            "open comment or fence above the launch slot")
        slot, *rest = rest[0].split(f"\n\n{AFTER_LAUNCH}")
        self.assertEqual(len(rest), 1, "end of the launch slot not found once")
        lines = slot.split("\n\n")
        self.assertEqual((len(lines), slot.count("\n")), (2, 2), "not two one-line paragraphs")
        poster, caption = lines
        for line in lines:
            self.assertNotRegex(line, r"<[A-Za-z/!?]|-->", "HTML in the launch slot")

        outer = builder.MARKDOWN_LINK.fullmatch(poster)
        self.assertTrue(outer and poster.startswith("[![") and "\\" not in poster,
                        "poster line is not one plain link")
        inner = builder.MARKDOWN_LINK.fullmatch(outer[2])
        self.assertTrue(inner and inner[1] == "!" and inner[2].strip(),
                        "poster link does not show one image with alt text")
        self.assertEqual((inner[3], outer[3]), (poster_url, video_url), "wrong poster targets")

        self.assertRegex(caption, r"^\*.+\*$", "caption is not one line of emphasis")
        shown = builder.MARKDOWN_LINK.findall(NOT_MARKUP.sub("x", caption))
        self.assertTrue(any(not image and label.strip() and "[" not in label and link == video_url
                            for image, label, link in shown), "no visible video link in caption")

    def test_every_link_resolves_from_an_installed_bundle(self):
        _name, members, _tarball = assemble(LINUX)
        text = members["README.md"][1].decode()
        prefix = f"{builder.REPOSITORY_URL}/"
        links = markdown_links(text)
        # Nothing that looks like a link may escape the pattern above.
        self.assertEqual(len(links), len(re.findall(r"\]\(", text)))
        pinned = 0
        for link in links:
            with self.subTest(link):
                if link.startswith("#"):
                    continue
                if not link.startswith("https://"):
                    self.assertIn(link, members)
                    continue
                pinned += self.check_repository_link(link)
        self.assertGreater(pinned, 10)
        # The poster is shown once. It links to the video, and so does the caption below it.
        assets = f"{COMMIT}/docs/assets/taintlock-launch-demo"
        self.assertEqual(links.count(f"{prefix}raw/{assets}-poster.png"), 1)
        self.assertEqual(links.count(f"{prefix}blob/{assets}.mp4"), 2)
        # The counts alone would also fit a poster that is not a link, or swapped targets.
        launch = (f"{prefix}raw/{assets}-poster.png", f"{prefix}blob/{assets}.mp4")
        self.assertEqual(linked_images(text).count(launch), 1)
        # None of the above notices a poster or caption that is commented out or shown as code.
        self.check_launch_video_block(text, *launch)

    def test_the_launch_poster_and_caption_have_to_be_visible(self):
        files = [f"docs/assets/taintlock-launch-demo{end}" for end in ("-poster.png", ".mp4")]
        pinned = [f"{builder.REPOSITORY_URL}/{view}/{COMMIT}/{path}"
                  for view, path in zip(("raw", "blob"), files)]

        def page(poster, caption, above="Text."):
            return (f"# Title\n\n{above}\n\n{BEFORE_LAUNCH}\n\n{poster}\n\n{caption}\n\n"
                    f"{AFTER_LAUNCH} More.**\n")

        # Damage in README.md goes through the builder. Damage in its output does not.
        for style, (image, video), finish in (
            ("source", files, lambda text: builder.bundled_readme(text, COMMIT)),
            ("assembled", pinned, str),
        ):
            poster = f"[![any alt]({image})]({video})"
            link = f"[video]({video})"
            caption = f"*Watch the {link}: a local model (`qwen2.5:3b`).*"
            for label, text in {
                "plain": page(poster, caption),
                "other alt text": page(poster.replace("any alt", "Other words, 2"), caption),
                "code in the link text": page(poster, caption.replace("[video]", "[`video`]")),
                "closed comment above": page(poster, caption, "<!-- a\n\n``` -->"),
                "closed fences above": page(poster, caption, "```sh\n<!--\n```\n\n~~~\n```\n~~~"),
            }.items():
                with self.subTest(label, style=style):
                    self.check_launch_video_block(finish(text), *pinned)

            above, layout = "above the launch slot", "not two one-line paragraphs"
            html, plain, hidden = "HTML in", "not one plain link", "no visible video link"
            for label, reason, text in (
                ("tilde fence", layout, page(f"~~~markdown\n{poster}\n~~~", caption)),
                ("spaced tilde fence", layout, page(f"~~~\n\n{poster}\n\n~~~", caption)),
                ("backtick fence", layout, page(f"```md\n{poster}\n```", caption)),
                ("comment lines", layout, page(f"<!--\n{poster}\n-->", caption)),
                ("inline comment", html, page(f"<!-- {poster} -->", caption)),
                ("comment in alt text", html, page(poster.replace("any", "<!--"), caption)),
                ("open comment above", above, page(poster, caption, "<!--")),
                ("open tilde fence above", above, page(poster, caption, "~~~markdown")),
                ("open backtick fence above", above, page(poster, caption, "```md")),
                ("fence opens in an inline comment", above,
                 page(poster, caption, "Text <!--\n```\n-->")),
                ("fence closed too short", above, page(poster, caption, "````\na\n```")),
                ("fence closed by the other mark", above, page(poster, caption, "~~~\na\n```")),
                ("indented", plain, page(f"    {poster}", caption)),
                ("code span", plain, page(f"`{poster}`", caption)),
                ("escaped", plain, page(f"\\{poster}", caption)),
                ("escaped alt end", plain, page(poster.replace("any alt", "alt\\"), caption)),
                ("detached", plain, page(f"![alt]({image}) [Watch]({video})", caption)),
                ("swapped", "wrong poster targets",
                 page(f"[![any alt]({video})]({image})", caption)),
                ("blank alt text", "alt text", page(poster.replace("any alt", " "), caption)),
                ("no caption", layout, page(poster, caption).replace(f"{caption}\n\n", "")),
                ("caption comment lines", layout, page(poster, f"<!--\n{caption}\n-->")),
                ("caption inline comment", html, page(poster, f"<!-- {caption} -->")),
                ("caption link comment", html,
                 page(poster, caption.replace(link, f"<!-- {link} -->"))),
                ("caption indented", "emphasis", page(poster, f"    {caption}")),
                ("caption link code", hidden, page(poster, caption.replace(link, f"`{link}`"))),
                ("caption link double code", hidden,
                 page(poster, caption.replace(link, f"`` {link} ` ``"))),
                ("caption link escaped", hidden, page(poster, caption.replace(link, f"\\{link}"))),
                ("caption link image", hidden, page(poster, caption.replace(link, f"!{link}"))),
            ):
                with self.subTest(label, style=style):
                    with self.assertRaisesRegex(AssertionError, reason):
                        self.check_launch_video_block(finish(text), *pinned)

    def test_only_an_image_inside_a_link_counts_as_a_linked_image(self):
        assets = f"{COMMIT}/docs/assets/taintlock-launch-demo"
        poster = f"{builder.REPOSITORY_URL}/raw/{assets}-poster.png"
        video = f"{builder.REPOSITORY_URL}/blob/{assets}.mp4"
        for text, count in (
            (f"[![any alt]({poster})]({video})", 1),
            (f"[![other words]({poster})]({video})\n\n*Watch the [video]({video}).*", 1),
            (f"![alt]({poster}) [Watch]({video})", 0),
            (f"[![alt]({video})]({poster})", 0),
            (f"[[alt]({poster})]({video})", 0),
            (f"![![alt]({poster})]({video})", 0),
            (f"[![ ]({poster})]({video})", 0),
            (f"[Watch ![alt]({poster})]({video})", 0),
        ):
            with self.subTest(text):
                # Every case has both targets, so only the structure can tell them apart.
                self.assertLessEqual({poster, video}, set(markdown_links(text)))
                self.assertEqual(linked_images(text).count((poster, video)), count)

    def test_a_link_pinned_to_another_commit_is_caught(self):
        base, wrong = builder.REPOSITORY_URL, "f" * 40
        poster, video = (f"docs/assets/taintlock-launch-demo{end}" for end in ("-poster.png", ".mp4"))
        nested = builder.bundled_readme(f"[![g]({poster})]({video})", COMMIT)
        for text, view, count in (
            (nested, "raw", 2),
            (nested, "blob", 2),
            (f"![g]({base}/raw/{COMMIT}/{poster})", "raw", 1),
            (f"[a]({base}/blob/{COMMIT}/docs/WORKFLOW.md#9-x)", "blob", 1),
            (f"[a]({base}/tree/{COMMIT}/docs/)", "tree", 1),
        ):
            with self.subTest(text, view=view):
                links = markdown_links(text)
                self.assertEqual([self.check_repository_link(link) for link in links], [True] * count)
                changed = markdown_links(text.replace(f"/{view}/{COMMIT}/", f"/{view}/{wrong}/"))
                [bad] = set(changed) - set(links)
                self.assertIn(f"/{view}/{wrong}/", bad)
                with self.assertRaisesRegex(AssertionError, "not pinned to"):
                    self.check_repository_link(bad)
        for link in ("https://example.test/y", f"https://example.test/a/b/raw/{wrong}/{poster}",
                     f"{base}-other/blob/{wrong}/docs/WORKFLOW.md"):
            with self.subTest(link):
                self.assertFalse(self.check_repository_link(link))

    def test_only_links_that_leave_the_bundle_change(self):
        base = builder.REPOSITORY_URL
        for text, expected in (
            ("[a](#x) [b](LICENSE) [c](https://example.test/y)", None),
            ("```bash\n[a](SECURITY.md)\n```\n", None),
            ("[a](docs/WORKFLOW.md#9-x)", f"[a]({base}/blob/{COMMIT}/docs/WORKFLOW.md#9-x)"),
            ("[`d/`](docs/)", f"[`d/`]({base}/tree/{COMMIT}/docs/)"),
            ("![g](docs/assets/demo.gif)", f"![g]({base}/raw/{COMMIT}/docs/assets/demo.gif)"),
            ("[![g](docs/assets/demo.gif)](docs/WORKFLOW.md)",
             f"[![g]({base}/raw/{COMMIT}/docs/assets/demo.gif)]({base}/blob/{COMMIT}/docs/WORKFLOW.md)"),
        ):
            with self.subTest(text):
                self.assertEqual(builder.bundled_readme(text, COMMIT), expected or text)

    def test_a_link_to_a_missing_file_stops_the_build(self):
        for link in ("docs/NO_SUCH_FILE.md", "../outside.md"):
            with self.subTest(link), self.assertRaisesRegex(SystemExit, "missing file"):
                builder.bundled_readme(f"[a]({link})", COMMIT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
