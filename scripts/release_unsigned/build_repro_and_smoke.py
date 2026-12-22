#!/usr/bin/env python3
"""Track A (Unsigned-Only R2e) — Cross-directory deterministic build verification from the verified
87-file filtered derivative source archive (omitting SECURITY.md), pinned Rust/C/ASM toolchain
governance, offline cargo metadata preservation, ELF GLIBC floor audit, M5 smoke, and
toolchain-gated local baseline comparison.

Python 3 stdlib only (run with: python3 -I -B).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Dict, List, Set, Tuple

GLIBC_VER_RE = re.compile(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?")
FORBIDDEN_PUBLIC_PATTERNS = [
    ("private_trial_kit", re.compile(r"taintlock-v5(?:\.1)?-(?:trial|mac-arm64|linux(?:-\w+)?)-kit", re.I)),
    ("unix_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")),
    ("private_tmp_path", re.compile(r"/private/tmp/")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("internal_host_vendor", re.compile(r"\bcontabo\b", re.I)),
    ("internal_tracking_id", re.compile(r"TAINTLOCK-V5-[A-Z0-9-]+-\d{8}-\d{4}")),
    ("private_phone_anchor", re.compile(r"phonemsg-[A-Z0-9]+")),
]

# Empirically verified public upstream library strings embedded in compiled taintlock binaries:
# - appro@openssl.org: OpenSSL/BoringSSL upstream assembly header inside crate `ring`
# - info@e-szigno.hu: Microsec e-Szigno Root CA 2017 public Mozilla root cert inside crate `webpki-roots`
# Every other email match in binary strings fails closed. Zero emails are permitted in generated JSON/text artifacts.
ALLOWED_BINARY_UPSTREAM_EMAILS = frozenset({
    "appro@openssl.org",
    "info@e-szigno.hu",
})
FILTERED_SOURCE_FILE_COUNT = 87


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_ver(v: str) -> Tuple[int, int, int]:
    parts = [int(x) for x in v.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def is_forbidden_security_md_path(member_path: str) -> bool:
    """Detect SECURITY.md under any case, leading ./, or directory depth."""
    norm = member_path.replace("\\", "/")
    for part in norm.split("/"):
        if part.strip().lower() == "security.md":
            return True
    return False


def check_public_hygiene(label: str, text: str) -> None:
    """Screen generated JSON/text artifacts; zero email addresses permitted."""
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for _ in pat.finditer(text):
            raise SystemExit(f"FAIL: Public hygiene violation category={pat_name} in {label} (match redacted)")


def check_binary_strings_hygiene(label: str, text: str) -> None:
    """Screen extracted binary strings; ONLY exact case-sensitive reviewed upstream entries are allowlisted."""
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(text):
            if pat_name == "email_address" and m.group(0) in ALLOWED_BINARY_UPSTREAM_EMAILS:
                continue
            raise SystemExit(f"FAIL: Public hygiene violation category={pat_name} in {label} (match redacted)")


def extract_verified_source(
    src_tarball: Path,
    expected_sha: str,
    expected_lock_sha: str,
    dest_parent: Path,
    expected_bytes: int | None = None,
) -> Path:
    """Verify filtered source tarball SHA-256, byte size, strict member safety (regular/dir only,
    unique root, no links, zero SECURITY.md variants, exact 87 files) BEFORE extraction."""
    if not src_tarball.is_file() or src_tarball.is_symlink():
        raise SystemExit("FAIL: Source tarball must be a regular non-symlink file")
    raw = src_tarball.read_bytes()
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise SystemExit(f"FAIL: Source tarball byte length mismatch before extraction: actual={len(raw)} expected={expected_bytes}")
    if sha256_bytes(raw) != expected_sha:
        raise SystemExit("FAIL: Source tarball SHA-256 mismatch before extraction")

    seen: Set[str] = set()
    roots: Set[str] = set()
    file_count = 0
    with tarfile.open(src_tarball, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            raise SystemExit("FAIL: Empty source tarball")
        for m in members:
            if m.name in seen:
                raise SystemExit(f"FAIL: Duplicate tar member rejected: {m.name}")
            seen.add(m.name)
            if "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                raise SystemExit(f"FAIL: Unsafe tar path rejected: {m.name}")
            if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                raise SystemExit(f"FAIL: Forbidden SECURITY.md member rejected in filtered source archive: {m.name}")
            if not (m.isfile() or m.isdir()):
                raise SystemExit(f"FAIL: Disallowed tar member type rejected: {m.name}")
            if m.isfile():
                file_count += 1
            roots.add(m.name.split("/", 1)[0])
        if len(roots) != 1:
            raise SystemExit(f"FAIL: Expected unique top-level root dir, found {sorted(roots)}")
        if file_count != FILTERED_SOURCE_FILE_COUNT:
            raise SystemExit(
                f"FAIL: Filtered source archive file count mismatch: actual={file_count} expected={FILTERED_SOURCE_FILE_COUNT}"
            )
        root_name = next(iter(roots))
        tf.extractall(dest_parent, filter="data")

    extracted = dest_parent / root_name
    if not extracted.is_dir():
        raise SystemExit("FAIL: Extracted root directory missing")
    lock_file = extracted / "Cargo.lock"
    if not lock_file.is_file() or sha256_bytes(lock_file.read_bytes()) != expected_lock_sha:
        raise SystemExit("FAIL: Extracted Cargo.lock SHA-256 mismatch")
    if not (extracted / "LICENSE").is_file():
        raise SystemExit("FAIL: Extracted LICENSE file missing")
    for p in extracted.rglob("*"):
        if is_forbidden_security_md_path(str(p.relative_to(extracted))):
            raise SystemExit(f"FAIL: Forbidden SECURITY.md found in extracted source tree: {p.name}")
    return extracted


def compare_two_binaries(path_a: Path, path_b: Path, out_diff_txt: Path | None = None) -> Dict[str, object]:
    a = path_a.read_bytes()
    b = path_b.read_bytes()
    min_len = min(len(a), len(b))
    diffs: List[Tuple[int, int, int]] = []
    for i in range(min_len):
        if a[i] != b[i]:
            diffs.append((i + 1, a[i], b[i]))
    size_diff = abs(len(a) - len(b))
    total_diffs = len(diffs) + size_diff
    if total_diffs > 0 and out_diff_txt is not None:
        lines = ["# 1-based-offset hex_a hex_b (ZERO TRUNCATION)\n"]
        for off, ba, bb in diffs:
            lines.append(f"{off} 0x{ba:02x} 0x{bb:02x}\n")
        if size_diff > 0:
            lines.append(f"# TAIL_DIFF len_a={len(a)} len_b={len(b)} extra_bytes={size_diff}\n")
        out_diff_txt.write_text("".join(lines), encoding="utf-8")
        os.chmod(out_diff_txt, 0o600)
    return {
        "sha256_a": sha256_bytes(a),
        "sha256_b": sha256_bytes(b),
        "bytes_a": len(a),
        "bytes_b": len(b),
        "diff_count": total_diffs,
        "equal": total_diffs == 0,
    }


def evaluate_local_baseline(
    actual_sha256: str,
    runner_toolchain_id: str,
    local_baseline_sha256: str | None,
    local_baseline_toolchain_id: str | None,
) -> Dict[str, str]:
    if not local_baseline_sha256 or not local_baseline_toolchain_id:
        return {
            "status": "NO_LOCAL_BASELINE_CONFIGURED",
            "reason": "No local single-host baseline configured for this target.",
        }
    if runner_toolchain_id != local_baseline_toolchain_id:
        return {
            "status": "TOOLCHAINS_DIFFER_NOT_CROSS_HOST_MATCH",
            "reason": (
                f"Runner toolchain ({runner_toolchain_id}) differs from local baseline ({local_baseline_toolchain_id}); "
                "cross-host raw binary equality is NOT claimed across differing rustc distributions or SDKs."
            ),
            "actual_sha256": actual_sha256,
            "local_baseline_sha256": local_baseline_sha256,
        }
    if actual_sha256 == local_baseline_sha256:
        return {
            "status": "MATCHED_TOOLCHAIN_CROSS_HOST_BIT_IDENTICAL",
            "reason": "OS/toolchain/SDK/linker matched local baseline and binary SHA-256 matched bit-for-bit.",
            "actual_sha256": actual_sha256,
            "local_baseline_sha256": local_baseline_sha256,
        }
    return {
        "status": "MATCHED_TOOLCHAIN_CROSS_HOST_DIVERGED_FAIL",
        "reason": "OS/toolchain/SDK/linker matched local baseline, yet binary SHA-256 diverged.",
        "actual_sha256": actual_sha256,
        "local_baseline_sha256": local_baseline_sha256,
    }


def extract_glibc_max_from_text(readelf_v_out: str, objdump_t_out: str) -> str:
    versions: Set[str] = set()
    for txt in (readelf_v_out, objdump_t_out):
        for m in GLIBC_VER_RE.finditer(txt):
            ver = f"{m.group(1)}.{m.group(2)}" + (f".{m.group(3)}" if m.group(3) else "")
            versions.add(ver)
    if not versions:
        raise SystemExit("FAIL: No GLIBC_* symbol version extracted from Linux ELF")
    return max(versions, key=parse_ver)


def audit_linux_elf_glibc(binary_path: Path, max_allowed_glibc: str) -> str:
    r_v = subprocess.run(["readelf", "-V", str(binary_path)], capture_output=True, text=True, check=True).stdout
    o_t = subprocess.run(["objdump", "-T", str(binary_path)], capture_output=True, text=True, check=True).stdout
    actual_max = extract_glibc_max_from_text(r_v, o_t)
    if parse_ver(actual_max) > parse_ver(max_allowed_glibc):
        raise SystemExit(
            f"FAIL: ELF requires GLIBC_{actual_max}, exceeding pinned ceiling GLIBC_{max_allowed_glibc} (do not widen support)"
        )
    r_n = subprocess.run(["readelf", "-n", str(binary_path)], capture_output=True, text=True, check=True).stdout
    if "Build ID:" not in r_n:
        raise SystemExit("FAIL: ELF missing NT_GNU_BUILD_ID (--build-id=sha1 required)")
    return actual_max


def probe_linux_c_asm_flags(cc_bin: str, probe_dir: Path) -> Tuple[List[str], Dict[str, str]]:
    """Explicitly probe C and preprocessed ASM prefix-map flags on the selected Linux compiler."""
    c_src = probe_dir / "probe.c"
    s_src = probe_dir / "probe.S"
    c_obj = probe_dir / "probe_c.o"
    s_obj = probe_dir / "probe_s.o"
    c_src.write_text("int tl_probe(void) { return 0; }\n", encoding="utf-8")
    s_src.write_text(".text\n.globl tl_asm_probe\ntl_asm_probe:\n  ret\n", encoding="utf-8")

    candidates = [
        ("ffile_prefix_map", f"-ffile-prefix-map={probe_dir}=/build/probe"),
        ("fdebug_compilation_dir", "-fdebug-compilation-dir=/build"),
        ("wa_debug_prefix_map", f"-Wa,--debug-prefix-map,{probe_dir}=/build/probe"),
    ]
    probe_results: Dict[str, str] = {}
    accepted_templates: List[str] = []

    sys_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
    for key, flag in candidates:
        c_proc = subprocess.run(
            [cc_bin, "-g3", "-c", flag, str(c_src), "-o", str(c_obj)],
            env=sys_env,
            capture_output=True, text=True, check=False,
        )
        s_proc = subprocess.run(
            [cc_bin, "-g3", "-c", flag, str(s_src), "-o", str(s_obj)],
            env=sys_env,
            capture_output=True, text=True, check=False,
        )
        if c_proc.returncode == 0 and s_proc.returncode == 0 and not c_proc.stderr.strip() and not s_proc.stderr.strip():
            probe_results[key] = "SUPPORTED_C_AND_S"
            accepted_templates.append(key)
        else:
            probe_results[key] = f"UNSUPPORTED_c_rc={c_proc.returncode}_s_rc={s_proc.returncode}"

    if "ffile_prefix_map" not in accepted_templates:
        raise SystemExit(f"FAIL: Selected Linux compiler {cc_bin} failed mandatory -ffile-prefix-map .c/.S probe")
    return accepted_templates, probe_results


def resolve_pinned_rust_env(rust_version: str, expected_rustc_commit: str, expected_host: str) -> Dict[str, str]:
    """Resolve exact rustup toolchain binaries and RUSTUP_HOME so env -i subprocesses are governed identically."""
    rustc_path = Path(
        subprocess.run(["rustup", "which", "--toolchain", rust_version, "rustc"], capture_output=True, text=True, check=True).stdout.strip()
    ).resolve()
    cargo_path = Path(
        subprocess.run(["rustup", "which", "--toolchain", rust_version, "cargo"], capture_output=True, text=True, check=True).stdout.strip()
    ).resolve()
    rustup_home = os.environ.get("RUSTUP_HOME") or str((Path.home() / ".rustup").resolve())
    tc_bin = str(rustc_path.parent)
    probe_env = {
        "PATH": f"{tc_bin}:/usr/bin:/bin",
        "RUSTUP_HOME": rustup_home,
        "RUSTUP_TOOLCHAIN": rust_version,
        "RUSTC": str(rustc_path),
        "CARGO": str(cargo_path),
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
    }
    rustc_vv = subprocess.run([str(rustc_path), "-vV"], env=probe_env, capture_output=True, text=True, check=True).stdout
    if f"commit-hash: {expected_rustc_commit}" not in rustc_vv:
        raise SystemExit(f"FAIL: Pinned rustc commit mismatch in isolated env:\n{rustc_vv}")
    if f"host: {expected_host}" not in rustc_vv:
        raise SystemExit(f"FAIL: Pinned rustc host mismatch in isolated env:\n{rustc_vv}")
    sysroot = Path(
        subprocess.run([str(rustc_path), "--print", "sysroot"], env=probe_env, capture_output=True, text=True, check=True).stdout.strip()
    ).resolve()
    cargo_v = subprocess.run([str(cargo_path), "-V"], env=probe_env, capture_output=True, text=True, check=True).stdout.strip()
    return {
        "rustc_path": str(rustc_path),
        "cargo_path": str(cargo_path),
        "tc_bin": tc_bin,
        "rustup_home": rustup_home,
        "rustup_toolchain": rust_version,
        "sysroot": str(sysroot),
        "rustc_vV": rustc_vv.strip(),
        "cargo_V": cargo_v,
    }


def collect_env_receipt(platform_name: str, rust_info: Dict[str, str], cc_bin: str, probe_results: Dict[str, str]) -> Tuple[Dict[str, object], str]:
    sys_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}

    def must_out(cmd: List[str]) -> str:
        proc = subprocess.run(cmd, env=sys_env, capture_output=True, text=True, check=True)
        return (proc.stdout + proc.stderr).strip()

    uname_srm = must_out(["uname", "-srm"])
    cc_ver = must_out([cc_bin, "--version"])
    if platform_name == "macos-arm64":
        sw_vers = must_out(["sw_vers"])
        sdk_ver = must_out(["xcrun", "--show-sdk-version"])
        ld_v = must_out(["ld", "-v"])
        receipt: Dict[str, object] = {
            "runner_label": "macos-26",
            "target_triple": "aarch64-apple-darwin",
            "uname_srm": uname_srm,
            "sw_vers": sw_vers,
            "sdk_version": sdk_ver,
            "rustc_vV": rust_info["rustc_vV"],
            "cargo_V": rust_info["cargo_V"],
            "cc_bin": cc_bin,
            "cc_version": cc_ver,
            "ld_v": ld_v,
            "apple_developer_id_signed": False,
            "apple_notarized": False,
            "signature_mode": "default_linker_adhoc_codesign_only",
        }
        tc_id = "|".join([
            rust_info["rustc_vV"].splitlines()[0],
            uname_srm,
            f"SDK {sdk_ver}",
            ld_v.splitlines()[0],
        ])
    else:
        os_rel = Path("/etc/os-release").read_text(encoding="utf-8").strip() if Path("/etc/os-release").exists() else ""
        lsm = Path("/sys/kernel/security/lsm").read_text(encoding="utf-8").strip() if Path("/sys/kernel/security/lsm").exists() else ""
        ld_ver = must_out(["ld", "--version"])
        ar_ver = must_out(["ar", "--version"])
        host_ldd = must_out(["ldd", "--version"])
        receipt = {
            "runner_label": "ubuntu-24.04",
            "target_triple": "x86_64-unknown-linux-gnu",
            "uname_srm": uname_srm,
            "os_release": os_rel,
            "lsm_list": lsm,
            "rustc_vV": rust_info["rustc_vV"],
            "cargo_V": rust_info["cargo_V"],
            "cc_bin": cc_bin,
            "cc_version": cc_ver,
            "ld_version": ld_ver,
            "ar_version": ar_ver,
            "host_ldd_version": host_ldd,
            "c_asm_flag_probes": probe_results,
            "glibc_policy_note": "Actual ELF GLIBC requirement audited via readelf -V and objdump -T; ceiling pinned at GLIBC_2.39.",
        }
        tc_id = "|".join([
            rust_info["rustc_vV"].splitlines()[0],
            uname_srm,
            cc_ver.splitlines()[0],
            ld_ver.splitlines()[0],
        ])
    return receipt, tc_id


def run_m5_smoke(binary_path: Path, platform_name: str, root_paths: List[str]) -> Dict[str, object]:
    expected_sha = sha256_bytes(binary_path.read_bytes())
    with tempfile.TemporaryDirectory(prefix="tlm5.") as td:
        os.chmod(td, 0o700)
        smoke_bin = Path(td) / "taintlock"
        shutil.copy2(binary_path, smoke_bin)
        os.chmod(smoke_bin, 0o700)
        if sha256_bytes(smoke_bin.read_bytes()) != expected_sha:
            raise SystemExit("FAIL: M5 verification copy SHA-256 mismatch")

        ver_proc = subprocess.run([str(smoke_bin), "--version"], capture_output=True, text=True, check=False)
        help_proc = subprocess.run([str(smoke_bin), "--help"], capture_output=True, text=True, check=False)
        if ver_proc.returncode != 0 or help_proc.returncode != 0 or not ver_proc.stdout.strip().startswith("taintlock"):
            raise SystemExit(f"FAIL: M5 CLI smoke failed version={ver_proc.returncode} help={help_proc.returncode}")

        # Frozen src/pending.rs (PendingStore::open) requires an existing `records/` subdirectory.
        empty_store = Path(td) / "empty_pending"
        records_dir = empty_store / "records"
        empty_store.mkdir(mode=0o700)
        records_dir.mkdir(mode=0o700)
        pre_store_entries = sorted(p.name for p in empty_store.iterdir())
        pre_records_entries = sorted(p.name for p in records_dir.iterdir())
        pre_store_mtime_ns = empty_store.stat().st_mtime_ns
        pre_records_mtime_ns = records_dir.stat().st_mtime_ns

        list_proc = subprocess.run(
            [str(smoke_bin), "pending", "list", "--pending-store", str(empty_store), "--json"],
            capture_output=True, text=True, check=False,
        )
        if list_proc.returncode != 0:
            raise SystemExit(f"FAIL: M5 offline pending list smoke failed rc={list_proc.returncode}")
        parsed = json.loads(list_proc.stdout)
        post_store_entries = sorted(p.name for p in empty_store.iterdir())
        post_records_entries = sorted(p.name for p in records_dir.iterdir())
        if (
            parsed.get("count") != 0
            or parsed.get("records") != []
            or post_store_entries != pre_store_entries
            or post_records_entries != pre_records_entries
            or post_store_entries != ["records"]
            or post_records_entries != []
            or empty_store.stat().st_mtime_ns != pre_store_mtime_ns
            or records_dir.stat().st_mtime_ns != pre_records_mtime_ns
        ):
            raise SystemExit("FAIL: M5 offline pending list JSON or zero-mutation check failed")

        if platform_name == "macos-arm64":
            cs = subprocess.run(["codesign", "--verify", "--verbose=2", str(smoke_bin)], capture_output=True, text=True, check=False)
            if cs.returncode != 0:
                raise SystemExit("FAIL: M5-macOS codesign --verify failed")
            ot = subprocess.run(["otool", "-l", str(smoke_bin)], capture_output=True, text=True, check=True).stdout
            if "LC_UUID" not in ot or "LC_CODE_SIGNATURE" not in ot:
                raise SystemExit("FAIL: M5-macOS missing LC_UUID or LC_CODE_SIGNATURE")

        st = subprocess.run(["strings", "-a", str(smoke_bin)], capture_output=True, text=True, check=True).stdout
        for needle in root_paths:
            if needle and needle in st:
                raise SystemExit("FAIL: Stage B build-root path leak found in compiled binary")
        check_binary_strings_hygiene(f"binary_strings_{platform_name}", st)

        return {
            "m5_shared": "PASS",
            "version_stdout": ver_proc.stdout.strip(),
            "pending_list_json_empty": True,
            "platform_checks": "PASS",
            "host_path_leaks": 0,
        }


def build_once(
    src_tarball: Path,
    expected_src_sha: str,
    expected_src_bytes: int | None,
    seed_cargo_home: Path,
    work_root: Path,
    platform_name: str,
    rust_info: Dict[str, str],
    cc_bin: str,
    accepted_linux_flags: List[str],
    source_date_epoch: str,
    expected_lock_sha: str,
) -> Path:
    work_root.mkdir(parents=True, exist_ok=True)
    work_phys = work_root.resolve()
    extract_parent = work_phys / "extract"
    extract_parent.mkdir(mode=0o700)
    extracted = extract_verified_source(
        src_tarball, expected_src_sha, expected_lock_sha, extract_parent, expected_bytes=expected_src_bytes
    )
    src_dir = work_phys / "src"
    extracted.rename(src_dir)

    cargo_home = work_phys / "cargo_home"
    target_dir = work_phys / "target"
    home_dir = work_phys / "home"
    tmp_dir = work_phys / "tmp"
    for d in (cargo_home, target_dir, home_dir, tmp_dir):
        d.mkdir(mode=0o700, exist_ok=True)
    shutil.copytree(seed_cargo_home / "registry", cargo_home / "registry")

    us = "\x1f"
    rf_parts = ["-C", "strip=debuginfo"]
    if platform_name == "macos-arm64":
        rf_parts += [
            "-C", "link-arg=-Wl,-reproducible",
            "-C", f"link-arg=-Wl,-oso_prefix,{work_phys}",
        ]
    else:
        rf_parts += ["-C", "link-arg=-Wl,--build-id=sha1"]
    rf_parts += [
        f"--remap-path-prefix={src_dir}=/build/src",
        f"--remap-path-prefix={cargo_home}=/build/cargo",
        f"--remap-path-prefix={target_dir}=/build/target",
        f"--remap-path-prefix={rust_info['sysroot']}=/build/rustc",
    ]

    cflag_list = [
        f"-ffile-prefix-map={src_dir}=/build/src",
        f"-ffile-prefix-map={cargo_home}=/build/cargo",
        f"-ffile-prefix-map={target_dir}=/build/target",
    ]
    if platform_name == "macos-arm64":
        cflag_list.append("-fdebug-compilation-dir=/build")
    else:
        if "fdebug_compilation_dir" in accepted_linux_flags:
            cflag_list.append("-fdebug-compilation-dir=/build")
        if "wa_debug_prefix_map" in accepted_linux_flags:
            cflag_list += [
                f"-Wa,--debug-prefix-map,{src_dir}=/build/src",
                f"-Wa,--debug-prefix-map,{cargo_home}=/build/cargo",
                f"-Wa,--debug-prefix-map,{target_dir}=/build/target",
            ]

    env = {
        "PATH": f"{rust_info['tc_bin']}:/usr/bin:/bin",
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "RUSTUP_HOME": rust_info["rustup_home"],
        "RUSTUP_TOOLCHAIN": rust_info["rustup_toolchain"],
        "RUSTC": rust_info["rustc_path"],
        "CARGO": rust_info["cargo_path"],
        "CC": cc_bin,
        "CARGO_HOME": str(cargo_home),
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": "1",
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1",
        "CARGO_ENCODED_RUSTFLAGS": us.join(rf_parts),
        "CFLAGS": " ".join(cflag_list),
        "ZERO_AR_DATE": "1",
        "SOURCE_DATE_EPOCH": source_date_epoch,
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
    }

    subprocess.run(
        [rust_info["cargo_path"], "build", "--offline", "--locked", "--release", "--bin", "taintlock"],
        cwd=str(src_dir),
        env=env,
        check=True,
    )
    return target_dir / "release" / "taintlock"


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--compare-only", action="store_true")
    p.add_argument("--bin-a")
    p.add_argument("--bin-b")
    p.add_argument("--bin-c")
    p.add_argument("--runner-toolchain-id", default="")
    p.add_argument("--platform", required=True, choices=["macos-arm64", "linux-x86_64"])
    p.add_argument("--target-triple", default="")
    p.add_argument("--rust-version", default="1.85.0")
    p.add_argument("--expected-rustc-commit", default="4d91de4e48198da2e33413efdcd9cd2cc0c46688")
    p.add_argument("--source-tarball")
    p.add_argument("--expected-source-sha256")
    p.add_argument("--expected-source-bytes", type=int)
    p.add_argument("--expected-lock-sha256")
    p.add_argument("--source-date-epoch", default="1797905041")
    p.add_argument("--local-baseline-sha256")
    p.add_argument("--local-baseline-toolchain-id")
    p.add_argument("--max-glibc-version", default="2.39")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--github-output")
    args = p.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.compare_only:
        eq_cmp = compare_two_binaries(Path(args.bin_a), Path(args.bin_b), out_dir / "diff-equal-len.txt")
        uneq_cmp = compare_two_binaries(Path(args.bin_a), Path(args.bin_c), out_dir / "diff-unequal-len.txt")
        local_cmp = evaluate_local_baseline(
            str(eq_cmp["sha256_a"]), args.runner_toolchain_id, args.local_baseline_sha256, args.local_baseline_toolchain_id
        )
        ok = bool(eq_cmp["equal"] and uneq_cmp["equal"])
        verdict = "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER" if ok else "FAIL_CROSS_DIR_DIVERGENCE"
        report = {
            "platform": args.platform,
            "verdict": verdict,
            "equal_length_pair": eq_cmp,
            "unequal_length_pair": uneq_cmp,
            "local_baseline_comparison": local_cmp,
        }
        (out_dir / f"repro-report-{args.platform}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if not ok or local_cmp["status"] == "MATCHED_TOOLCHAIN_CROSS_HOST_DIVERGED_FAIL":
            raise SystemExit(f"FAIL: {verdict} local={local_cmp['status']}")
        print(f"COMPARE_ONLY_OK verdict={verdict} local={local_cmp['status']}")
        return

    target_triple = args.target_triple or ("aarch64-apple-darwin" if args.platform == "macos-arm64" else "x86_64-unknown-linux-gnu")
    rust_info = resolve_pinned_rust_env(args.rust_version, args.expected_rustc_commit, target_triple)
    cc_bin = "/usr/bin/clang" if args.platform == "macos-arm64" else "/usr/bin/gcc"

    with tempfile.TemporaryDirectory(prefix="tlrepro.") as td:
        os.chmod(td, 0o700)
        base = Path(td).resolve()

        accepted_linux_flags: List[str] = []
        probe_results: Dict[str, str] = {}
        if args.platform == "linux-x86_64":
            probe_dir = base / "cc_probe"
            probe_dir.mkdir(mode=0o700)
            accepted_linux_flags, probe_results = probe_linux_c_asm_flags(cc_bin, probe_dir)

        env_receipt, runner_tc_id = collect_env_receipt(args.platform, rust_info, cc_bin, probe_results)
        env_bytes = (json.dumps(env_receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
        check_public_hygiene(f"env_receipt_{args.platform}", env_bytes.decode("utf-8"))
        env_path = out_dir / f"env-receipt-{args.platform}.json"
        env_path.write_bytes(env_bytes)
        os.chmod(env_path, 0o600)

        fetch_root = base / "fetch_seed"
        fetch_src_parent = fetch_root / "extract"
        fetch_cargo = fetch_root / "cargo_home"
        fetch_src_parent.mkdir(parents=True, mode=0o700)
        fetch_cargo.mkdir(parents=True, mode=0o700)
        fetch_src = extract_verified_source(
            Path(args.source_tarball), args.expected_source_sha256, args.expected_lock_sha256, fetch_src_parent,
            expected_bytes=args.expected_source_bytes,
        )
        fetch_env = {
            "PATH": f"{rust_info['tc_bin']}:/usr/bin:/bin",
            "HOME": str(fetch_root),
            "RUSTUP_HOME": rust_info["rustup_home"],
            "RUSTUP_TOOLCHAIN": rust_info["rustup_toolchain"],
            "RUSTC": rust_info["rustc_path"],
            "CARGO": rust_info["cargo_path"],
            "CARGO_HOME": str(fetch_cargo),
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
        }
        subprocess.run([rust_info["cargo_path"], "fetch", "--locked"], cwd=str(fetch_src), env=fetch_env, check=True)

        meta_env = {**fetch_env, "CARGO_NET_OFFLINE": "true"}
        meta_stdout = subprocess.run(
            [
                rust_info["cargo_path"], "metadata", "--offline", "--locked",
                "--format-version", "1", "--filter-platform", target_triple,
                "--manifest-path", str(fetch_src / "Cargo.toml"),
            ],
            env=meta_env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        meta_path = out_dir / f"target-metadata-{args.platform}.json"
        meta_path.write_text(meta_stdout, encoding="utf-8")
        os.chmod(meta_path, 0o600)

        root_a = base / "root_aaa"
        root_b = base / "root_bbb"
        root_c = base / "longer_root_bbbbbbbb"
        bin_a = build_once(Path(args.source_tarball), args.expected_source_sha256, args.expected_source_bytes, fetch_cargo, root_a, args.platform, rust_info, cc_bin, accepted_linux_flags, args.source_date_epoch, args.expected_lock_sha256)
        bin_b = build_once(Path(args.source_tarball), args.expected_source_sha256, args.expected_source_bytes, fetch_cargo, root_b, args.platform, rust_info, cc_bin, accepted_linux_flags, args.source_date_epoch, args.expected_lock_sha256)
        bin_c = build_once(Path(args.source_tarball), args.expected_source_sha256, args.expected_source_bytes, fetch_cargo, root_c, args.platform, rust_info, cc_bin, accepted_linux_flags, args.source_date_epoch, args.expected_lock_sha256)

        eq_cmp = compare_two_binaries(bin_a, bin_b, out_dir / f"diff-{args.platform}-equal-len.txt")
        uneq_cmp = compare_two_binaries(bin_a, bin_c, out_dir / f"diff-{args.platform}-unequal-len.txt")
        local_cmp = evaluate_local_baseline(
            str(eq_cmp["sha256_a"]), runner_tc_id, args.local_baseline_sha256, args.local_baseline_toolchain_id
        )

        glibc_max = ""
        if args.platform == "linux-x86_64":
            glibc_max = audit_linux_elf_glibc(bin_a, args.max_glibc_version)

        smoke = run_m5_smoke(bin_a, args.platform, [str(root_a), str(root_b), str(root_c), str(base)])
        ok = bool(eq_cmp["equal"] and uneq_cmp["equal"])
        verdict = "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER" if ok else "FAIL_CROSS_DIR_DIVERGENCE"

        report = {
            "platform": args.platform,
            "verdict": verdict,
            "runner_toolchain_id": runner_tc_id,
            "equal_length_pair": eq_cmp,
            "unequal_length_pair": uneq_cmp,
            "local_baseline_comparison": local_cmp,
            "glibc_max_version": glibc_max,
            "m5_smoke": smoke,
        }
        rep_bytes = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
        check_public_hygiene(f"repro_report_{args.platform}", rep_bytes.decode("utf-8"))
        rep_path = out_dir / f"repro-report-{args.platform}.json"
        rep_path.write_bytes(rep_bytes)
        os.chmod(rep_path, 0o600)

        if not ok:
            raise SystemExit(
                f"FAIL: Cross-directory reproducibility failed on {args.platform}: "
                f"equal_diffs={eq_cmp['diff_count']} unequal_diffs={uneq_cmp['diff_count']}"
            )
        if local_cmp["status"] == "MATCHED_TOOLCHAIN_CROSS_HOST_DIVERGED_FAIL":
            raise SystemExit("FAIL: Matched toolchain diverged from local baseline")

        final_bin = out_dir / "taintlock"
        shutil.copy2(bin_a, final_bin)
        os.chmod(final_bin, 0o700)

        if args.github_output:
            with open(args.github_output, "a", encoding="utf-8") as f:
                f.write(f"repro_verdict={verdict}\n")
                f.write(f"local_baseline_status={local_cmp['status']}\n")
                if glibc_max:
                    f.write(f"glibc_max_version={glibc_max}\n")

        print(f"UNSIGNED_REPRO_VERIFIED_OK platform={args.platform} sha256={eq_cmp['sha256_a']} local={local_cmp['status']}")


if __name__ == "__main__":
    main()
