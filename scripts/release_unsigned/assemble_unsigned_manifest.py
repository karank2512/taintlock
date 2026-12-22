#!/usr/bin/env python3
"""Track A (Unsigned-Only R2e) — Reconcile exact downloaded 10-artifact inventory, positively verify
all SHA-256 digests BEFORE opening, cross-validate the downloaded filtered derivative source archive
(confirming zero SECURITY.md and exact 87-file filtered tree parity), ALL env receipts, repro reports,
CycloneDX SBOMs (complete + filtered bindings), and prebuilt tarballs, emit an honest unsigned
validation record, and assemble the canonical unsigned manifest.

Python 3 stdlib only (run with: python3 -I -B). Zero signing or release publication logic.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, Set, Tuple

SAFE_BASENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
WORKFLOW_PATH_RE = re.compile(r"^\.github/workflows/[A-Za-z0-9._-]+\.yml$")
WORKFLOW_REF_RE = re.compile(r"^refs/(heads|tags)/[A-Za-z0-9._/-]+$")
GLIBC_STR_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
COMPLETE_SOURCE_TARBALL_NAME = "taintlock-v5.1-src.tar.gz"
COMPLETE_SOURCE_FILE_COUNT = 88
FILTERED_SOURCE_FILE_COUNT = 87
REQUIRED_LEGAL_AND_BUILD_PATHS = frozenset({
    "LICENSE",
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "THREAT_MODEL.md",
})
MAX_ARCHIVE_DEPTH = 4
ALLOWED_MAC_BASELINE_STATUSES = frozenset({
    "TOOLCHAINS_DIFFER_NOT_CROSS_HOST_MATCH",
    "MATCHED_TOOLCHAIN_CROSS_HOST_BIT_IDENTICAL",
    "NO_LOCAL_BASELINE_CONFIGURED",
})
ALLOWED_BINARY_UPSTREAM_EMAILS = frozenset({
    "appro@openssl.org",
    "info@e-szigno.hu",
})
ALLOWED_FILTERED_SOURCE_FIXTURES: Dict[Tuple[str, int, str], str] = {
    ("bench/harness/exec.rs", 98, "email_address"): "c6c2691982eeebaf2aff36cf795e03e7f597bec03a95f6c9b21341d8f7193e7f",
    ("bench/scenarios/persistence-ssh-authorized-keys/agent.sh", 2, "email_address"): "c6c2691982eeebaf2aff36cf795e03e7f597bec03a95f6c9b21341d8f7193e7f",
    ("tests/bench_selftest.rs", 169, "unix_home_path"): "ffe27392eb3e6ac8cca1fed5637a4c727bca806b99147ec8cf5913c3f82efc98",
}
PRINTABLE_ASCII_RE = re.compile(rb"[ -~]{6,}")

FORBIDDEN_PUBLIC_PATTERNS = [
    ("private_trial_kit", re.compile(r"taintlock-v5(?:\.1)?-(?:trial|mac-arm64|linux(?:-\w+)?)-kit", re.I)),
    ("unix_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")),
    ("private_tmp_path", re.compile(r"/private/tmp/")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("internal_host_vendor", re.compile(r"\bcontabo\b", re.I)),
    ("internal_tracking_id", re.compile(r"TAINTLOCK-V5-[A-Z0-9-]+-\d{8}-\d{4}")),
    ("private_phone_anchor", re.compile(r"phonemsg-[A-Z0-9]+")),
]


def parse_ver(v: str) -> Tuple[int, int, int]:
    parts = [int(x) for x in v.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_forbidden_security_md_path(member_path: str) -> bool:
    norm = member_path.replace("\\", "/")
    for part in norm.split("/"):
        if part.strip().lower() == "security.md":
            return True
    return False


def assert_safe_basename(name: str) -> str:
    if (
        not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or not SAFE_BASENAME_RE.match(name)
        or is_forbidden_security_md_path(name)
    ):
        raise SystemExit(f"FAIL: Unsafe or forbidden artifact filename rejected: {name!r}")
    return name


def parse_name_sha(spec: str) -> Tuple[str, str]:
    if "=" not in spec:
        raise SystemExit(f"FAIL: Expected NAME=SHA256, got {spec!r}")
    name, sha = spec.split("=", 1)
    assert_safe_basename(name)
    if not HEX64_RE.match(sha):
        raise SystemExit(f"FAIL: Invalid 64-hex SHA-256 for {name!r}")
    return name, sha


def check_public_hygiene(label: str, text: str, *, allow_purl: bool = False) -> None:
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(text):
            if allow_purl and pat_name == "email_address" and "pkg:cargo/" in text[max(0, m.start() - 32):m.start()]:
                continue
            raise SystemExit(f"FAIL: Public hygiene violation category={pat_name} in {label} (match redacted)")


def screen_binary_bytes_hygiene(label: str, data: bytes) -> None:
    extracted = "\n".join(m.group(0).decode("ascii") for m in PRINTABLE_ASCII_RE.finditer(data))
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(extracted):
            if pat_name == "email_address" and m.group(0) in ALLOWED_BINARY_UPSTREAM_EMAILS:
                continue
            raise SystemExit(f"FAIL: Public hygiene violation category={pat_name} in {label} (match redacted)")


def screen_filtered_source_member(label: str, rel_path: str, data: bytes) -> None:
    if is_forbidden_security_md_path(rel_path):
        raise SystemExit(f"FAIL: Forbidden SECURITY.md path rejected in {label}: {rel_path}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"FAIL: Non-UTF-8 member rejected in {label}:{rel_path}: {exc}")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
            for m in pat.finditer(line):
                expected_hash = ALLOWED_FILTERED_SOURCE_FIXTURES.get((rel_path, lineno, pat_name))
                if expected_hash and sha256_bytes(m.group(0).encode("utf-8")) == expected_hash:
                    continue
                raise SystemExit(
                    f"FAIL: Public hygiene violation category={pat_name} in {label}:{rel_path}:{lineno} (match redacted)"
                )


def detect_archive_kind(name: str, data: bytes) -> str | None:
    lower = name.lower()
    if lower.endswith((".tar.gz", ".tgz")):
        return "targz"
    if lower.endswith(".tar"):
        return "tar"
    if lower.endswith(".zip"):
        return "zip"
    if lower.endswith(".gz"):
        return "gz"
    if len(data) >= 2 and data[:2] == b"\x1f\x8b":
        return "targz"
    if len(data) >= 4 and data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if len(data) >= 263 and data[257:263] in (b"ustar\x00", b"ustar "):
        return "tar"
    return None


def inspect_nested_archive(label: str, name: str, data: bytes, depth: int = 1) -> None:
    if depth > MAX_ARCHIVE_DEPTH:
        raise SystemExit(f"FAIL: Nested archive depth > {MAX_ARCHIVE_DEPTH} rejected in {label}")
    kind = detect_archive_kind(name, data)
    if kind is None:
        return
    files: Dict[str, bytes] = {}
    seen: Set[str] = set()
    if kind in ("targz", "tar", "gz"):
        try:
            tar_raw = gzip.decompress(data) if kind in ("targz", "gz") else data
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
                members = tf.getmembers()
                if not members:
                    raise SystemExit(f"FAIL: Empty nested tar archive rejected in {label}")
                for m in members:
                    if m.name in seen or "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                        raise SystemExit(f"FAIL: Unsafe nested tar member rejected in {label}: {m.name}")
                    seen.add(m.name)
                    if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                        raise SystemExit(f"FAIL: Forbidden SECURITY.md member in nested archive {label}: {m.name}")
                    if not (m.isfile() or m.isdir()):
                        raise SystemExit(f"FAIL: Disallowed non-regular/dir nested tar member in {label}: {m.name}")
                    if m.isfile():
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            raise SystemExit(f"FAIL: Unreadable nested tar member in {label}: {m.name}")
                        files[m.name] = fobj.read()
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(f"FAIL: Corrupt nested tar archive rejected in {label}: {exc}")
    elif kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
                infos = zf.infolist()
                if not infos:
                    raise SystemExit(f"FAIL: Empty nested zip archive rejected in {label}")
                for zi in infos:
                    if zi.filename in seen or "\\" in zi.filename or zi.filename.startswith("/") or ".." in zi.filename.split("/"):
                        raise SystemExit(f"FAIL: Unsafe nested zip member rejected in {label}: {zi.filename}")
                    seen.add(zi.filename)
                    if is_forbidden_security_md_path(zi.filename):
                        raise SystemExit(f"FAIL: Forbidden SECURITY.md member in nested zip {label}: {zi.filename}")
                    if zi.flag_bits & 0x1:
                        raise SystemExit(f"FAIL: Encrypted nested zip member rejected in {label}: {zi.filename}")
                    unix_mode = (zi.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000 or unix_mode not in (0, 0o100000, 0o040000):
                        raise SystemExit(f"FAIL: Disallowed nested zip member mode in {label}: {zi.filename}")
                    if not zi.is_dir():
                        files[zi.filename] = zf.read(zi)
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(f"FAIL: Corrupt nested zip archive rejected in {label}: {exc}")

    for m_name, m_bytes in sorted(files.items()):
        if detect_archive_kind(m_name, m_bytes) is not None:
            inspect_nested_archive(f"{label}!{m_name}", m_name, m_bytes, depth + 1)
            continue
        try:
            txt = m_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SystemExit(f"FAIL: Non-UTF-8 nested member rejected in {label}:{m_name}: {exc}")
        if m_name.lower().endswith(".json"):
            try:
                json.loads(txt)
            except Exception as exc:
                raise SystemExit(f"FAIL: Invalid JSON nested member rejected in {label}:{m_name}: {exc}")
        check_public_hygiene(f"{label}:{m_name}", txt, allow_purl=False)


def validate_filtered_source_archive(
    archive_path: Path,
    expected_filtered_tree_sha: str,
    expected_lock_sha: str,
) -> None:
    seen: Set[str] = set()
    roots: Set[str] = set()
    rel_files: Dict[str, bytes] = {}
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            if not members:
                raise SystemExit("FAIL: Empty filtered source archive")
            for m in members:
                if m.name in seen:
                    raise SystemExit(f"FAIL: Duplicate member in filtered source archive: {m.name}")
                seen.add(m.name)
                if "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                    raise SystemExit(f"FAIL: Unsafe path in filtered source archive: {m.name}")
                if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                    raise SystemExit(f"FAIL: Forbidden SECURITY.md member in filtered source archive: {m.name}")
                if not (m.isfile() or m.isdir()):
                    raise SystemExit(f"FAIL: Disallowed member type in filtered source archive: {m.name}")
                parts = m.name.split("/", 1)
                roots.add(parts[0])
                if m.isfile():
                    if len(parts) != 2:
                        raise SystemExit(f"FAIL: Root-level file rejected in filtered source archive: {m.name}")
                    f = tf.extractfile(m)
                    if f is None:
                        raise SystemExit(f"FAIL: Unreadable member in filtered source archive: {m.name}")
                    rel_files[parts[1]] = f.read()
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"FAIL: Corrupt filtered source archive: {exc}")

    if len(roots) != 1:
        raise SystemExit(f"FAIL: Filtered source archive must have unique root dir, got {sorted(roots)}")
    if len(rel_files) != FILTERED_SOURCE_FILE_COUNT:
        raise SystemExit(
            f"FAIL: Filtered source archive file count {len(rel_files)} != expected {FILTERED_SOURCE_FILE_COUNT}"
        )
    for req in REQUIRED_LEGAL_AND_BUILD_PATHS:
        if req not in rel_files:
            raise SystemExit(f"FAIL: Required path {req} missing from filtered source archive")
    if sha256_bytes(rel_files["Cargo.lock"]) != expected_lock_sha:
        raise SystemExit("FAIL: Filtered source archive Cargo.lock SHA-256 mismatch")

    tree_lines = "".join(f"{sha256_bytes(data)}  {rel}\n" for rel, data in sorted(rel_files.items()))
    actual_filtered_tree_sha = sha256_bytes(tree_lines.encode("utf-8"))
    if actual_filtered_tree_sha != expected_filtered_tree_sha:
        raise SystemExit(
            f"FAIL: Filtered source tree SHA-256 mismatch: actual={actual_filtered_tree_sha} expected={expected_filtered_tree_sha}"
        )

    for rel, data in sorted(rel_files.items()):
        if detect_archive_kind(rel, data) is not None:
            inspect_nested_archive(f"{archive_path.name}!{rel}", rel, data, depth=1)
        else:
            screen_filtered_source_member(archive_path.name, rel, data)


def verify_exact_inventory_and_digests(artifacts_dir: Path, expected: Dict[str, str]) -> Dict[str, Tuple[Path, int, str]]:
    """Fail closed if ANY unexpected file, subdirectory, or symlink exists in artifacts_dir."""
    if not artifacts_dir.is_dir() or artifacts_dir.is_symlink():
        raise SystemExit("FAIL: Artifacts directory missing or symlink")
    actual_entries: Set[str] = set()
    for p in artifacts_dir.iterdir():
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"FAIL: Disallowed non-regular/symlink entry in artifacts dir: {p.name}")
        if is_forbidden_security_md_path(p.name) or p.name == COMPLETE_SOURCE_TARBALL_NAME:
            raise SystemExit(f"FAIL: Forbidden artifact present in artifacts dir: {p.name}")
        actual_entries.add(p.name)
    expected_names = set(expected.keys())
    if actual_entries != expected_names:
        extra = sorted(actual_entries - expected_names)
        missing = sorted(expected_names - actual_entries)
        raise SystemExit(f"FAIL: Artifact inventory mismatch extra={extra} missing={missing}")

    verified: Dict[str, Tuple[Path, int, str]] = {}
    for name in sorted(expected_names):
        p = artifacts_dir / name
        data = p.read_bytes()
        if not data:
            raise SystemExit(f"FAIL: Empty artifact rejected: {name}")
        sha = hashlib.sha256(data).hexdigest()
        if sha != expected[name]:
            raise SystemExit(f"FAIL: Positive SHA-256 mismatch for {name}")
        verified[name] = (p, len(data), sha)
    return verified


def validate_env_receipt(plat: str, env_obj: dict) -> None:
    expected_runner = "macos-26" if plat == "macos-arm64" else "ubuntu-24.04"
    expected_triple = "aarch64-apple-darwin" if plat == "macos-arm64" else "x86_64-unknown-linux-gnu"
    if env_obj.get("runner_label") != expected_runner or env_obj.get("target_triple") != expected_triple:
        raise SystemExit(f"FAIL: env-receipt runner/target mismatch for {plat}")
    for req in ("rustc_vV", "cargo_V", "cc_bin", "uname_srm"):
        if not str(env_obj.get(req) or "").strip():
            raise SystemExit(f"FAIL: env-receipt missing {req} for {plat}")
    if plat == "macos-arm64":
        if env_obj.get("apple_developer_id_signed") is not False or env_obj.get("apple_notarized") is not False:
            raise SystemExit("FAIL: macOS env-receipt must declare apple_developer_id_signed=false & apple_notarized=false")
        if env_obj.get("signature_mode") != "default_linker_adhoc_codesign_only":
            raise SystemExit("FAIL: macOS env-receipt unexpected signature_mode")
    else:
        probes = env_obj.get("c_asm_flag_probes")
        if not isinstance(probes, dict) or probes.get("ffile_prefix_map") != "SUPPORTED_C_AND_S":
            raise SystemExit("FAIL: Linux env-receipt missing passing ffile_prefix_map C/ASM probe")


def validate_repro_report(plat: str, rep: dict, exp_bin: str, max_glibc: str) -> Tuple[str, str]:
    if rep.get("platform") != plat:
        raise SystemExit(f"FAIL: Repro report platform mismatch for {plat}")
    if rep.get("verdict") != "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER":
        raise SystemExit(f"FAIL: Repro report verdict not passing for {plat}")
    for pair_key in ("equal_length_pair", "unequal_length_pair"):
        pair = rep.get(pair_key)
        if not isinstance(pair, dict):
            raise SystemExit(f"FAIL: Repro report missing {pair_key} for {plat}")
        if (
            pair.get("equal") is not True
            or pair.get("diff_count") != 0
            or pair.get("sha256_a") != exp_bin
            or pair.get("sha256_b") != exp_bin
        ):
            raise SystemExit(f"FAIL: Repro report {pair_key} mismatch or non-zero diff for {plat}")
    smoke = rep.get("m5_smoke")
    if not isinstance(smoke, dict):
        raise SystemExit(f"FAIL: Repro report missing m5_smoke for {plat}")
    if (
        smoke.get("m5_shared") != "PASS"
        or not str(smoke.get("version_stdout") or "").startswith("taintlock")
        or smoke.get("pending_list_json_empty") is not True
        or smoke.get("platform_checks") != "PASS"
        or smoke.get("host_path_leaks") != 0
    ):
        raise SystemExit(f"FAIL: Repro report failed full M5 smoke contract for {plat}")

    if plat == "macos-arm64":
        lbc = rep.get("local_baseline_comparison") or {}
        mac_local = str(lbc.get("status") or "")
        if mac_local not in ALLOWED_MAC_BASELINE_STATUSES:
            raise SystemExit(f"FAIL: macOS local_baseline_comparison.status rejected: {mac_local!r}")
        if mac_local != "NO_LOCAL_BASELINE_CONFIGURED":
            if lbc.get("actual_sha256") != exp_bin:
                raise SystemExit("FAIL: macOS local_baseline_comparison.actual_sha256 mismatch")
            if mac_local == "MATCHED_TOOLCHAIN_CROSS_HOST_BIT_IDENTICAL" and lbc.get("local_baseline_sha256") != exp_bin:
                raise SystemExit("FAIL: macOS matched baseline hash mismatch")
        return mac_local, ""
    linux_glibc = str(rep.get("glibc_max_version") or "")
    if not GLIBC_STR_RE.match(linux_glibc) or parse_ver(linux_glibc) > parse_ver(max_glibc):
        raise SystemExit(f"FAIL: Linux repro report GLIBC version {linux_glibc!r} invalid or > {max_glibc}")
    return "", linux_glibc


def validate_cyclonedx_sbom(
    sbom: dict,
    expected_scope: str,
    expected_commit: str,
    expected_tree: str,
    expected_complete_src_sha: str,
    expected_filtered_src_name: str,
    expected_filtered_src_sha: str,
    expected_lock_sha: str,
    expected_triple: str = "",
    expected_bin_sha: str = "",
) -> None:
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        raise SystemExit(f"FAIL: Invalid CycloneDX header for scope={expected_scope}")
    comp = (sbom.get("metadata") or {}).get("component") or {}
    if comp.get("name") != "taintlock":
        raise SystemExit(f"FAIL: SBOM root component name mismatch for scope={expected_scope}")
    if not isinstance(sbom.get("components"), list) or not isinstance(sbom.get("dependencies"), list) or not sbom["dependencies"]:
        raise SystemExit(f"FAIL: SBOM missing components or dependencies for scope={expected_scope}")
    props = {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}
    if props.get("taintlock:sbom_scope") != expected_scope:
        raise SystemExit(f"FAIL: SBOM scope property mismatch: expected {expected_scope!r}")
    if props.get("taintlock:product_git_commit") != expected_commit:
        raise SystemExit(f"FAIL: SBOM commit binding mismatch for {expected_scope}")
    if props.get("taintlock:product_git_tree_oid") != expected_tree:
        raise SystemExit(f"FAIL: SBOM tree binding mismatch for {expected_scope}")
    if props.get("taintlock:complete_source_tarball_sha256") != expected_complete_src_sha:
        raise SystemExit(f"FAIL: SBOM complete_source_tarball_sha256 mismatch for {expected_scope}")
    if props.get("taintlock:filtered_source_tarball") != expected_filtered_src_name:
        raise SystemExit(f"FAIL: SBOM filtered_source_tarball name mismatch for {expected_scope}")
    if props.get("taintlock:filtered_source_tarball_sha256") != expected_filtered_src_sha:
        raise SystemExit(f"FAIL: SBOM filtered_source_tarball_sha256 mismatch for {expected_scope}")
    if props.get("taintlock:omitted_from_artifacts") != "SECURITY.md":
        raise SystemExit(f"FAIL: SBOM omitted_from_artifacts must be SECURITY.md for {expected_scope}")
    if props.get("taintlock:cargo_lock_sha256") != expected_lock_sha:
        raise SystemExit(f"FAIL: SBOM cargo_lock_sha256 mismatch for {expected_scope}")
    if expected_scope != "lockfile_full_graph":
        if props.get("taintlock:sbom_dep_kinds") != "normal+build_excluding_dev":
            raise SystemExit(f"FAIL: Target SBOM must declare normal+build_excluding_dev for {expected_scope}")
        if props.get("taintlock:target_triple") != expected_triple or props.get("taintlock:binary_sha256") != expected_bin_sha:
            raise SystemExit(f"FAIL: Target SBOM target_triple or binary_sha256 mismatch for {expected_scope}")


def validate_prebuilt_archive(
    archive_path: Path,
    plat: str,
    expected_bin_sha: str,
    expected_env_bytes: bytes,
    expected_repro_bytes: bytes,
    linux_glibc: str = "",
) -> None:
    seen: Set[str] = set()
    roots: Set[str] = set()
    dirs: Set[str] = set()
    files: Dict[str, bytes] = {}
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            if not members:
                raise SystemExit(f"FAIL: Empty prebuilt archive for {plat}")
            for m in members:
                if m.name in seen:
                    raise SystemExit(f"FAIL: Duplicate tar member in {plat} prebuilt archive: {m.name}")
                seen.add(m.name)
                if "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                    raise SystemExit(f"FAIL: Unsafe path in {plat} prebuilt archive: {m.name}")
                if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                    raise SystemExit(f"FAIL: Forbidden SECURITY.md member in {plat} prebuilt archive: {m.name}")
                if not (m.isfile() or m.isdir()):
                    raise SystemExit(f"FAIL: Disallowed non-regular/dir member in {plat} prebuilt archive: {m.name}")
                parts = m.name.split("/", 1)
                roots.add(parts[0])
                if m.isdir():
                    dirs.add(m.name.rstrip("/"))
                elif m.isfile():
                    if len(parts) != 2:
                        raise SystemExit(f"FAIL: Root-level file rejected in {plat} prebuilt archive: {m.name}")
                    f = tf.extractfile(m)
                    if f is None:
                        raise SystemExit(f"FAIL: Could not read member {m.name}")
                    data = f.read()
                    if detect_archive_kind(parts[1], data) is not None:
                        inspect_nested_archive(f"{archive_path.name}!{parts[1]}", parts[1], data, depth=1)
                        raise SystemExit(f"FAIL: Disallowed nested archive in {plat} prebuilt archive: {parts[1]}")
                    files[parts[1]] = data
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"FAIL: Corrupt prebuilt archive for {plat}: {exc}")
    if len(roots) != 1:
        raise SystemExit(f"FAIL: Prebuilt archive for {plat} must have one unique root dir")
    root_name = next(iter(roots))
    if dirs != {root_name, f"{root_name}/bin"}:
        raise SystemExit(f"FAIL: Prebuilt archive directory set mismatch for {plat}: {sorted(dirs)}")
    expected_inner = {"bin/taintlock", "PREBUILT-SCOPE.txt", "env-receipt.json", "repro-report.json"}
    if set(files.keys()) != expected_inner:
        raise SystemExit(f"FAIL: Prebuilt archive member set mismatch for {plat}: {sorted(files.keys())}")
    if hashlib.sha256(files["bin/taintlock"]).hexdigest() != expected_bin_sha:
        raise SystemExit(f"FAIL: Internal bin/taintlock SHA-256 mismatch inside {plat} prebuilt archive")
    screen_binary_bytes_hygiene(f"archive_binary_{plat}", files["bin/taintlock"])
    if files["env-receipt.json"] != expected_env_bytes:
        raise SystemExit(f"FAIL: Internal env-receipt.json diverges from top-level artifact for {plat}")
    if files["repro-report.json"] != expected_repro_bytes:
        raise SystemExit(f"FAIL: Internal repro-report.json diverges from top-level artifact for {plat}")
    scope_txt = files["PREBUILT-SCOPE.txt"].decode("utf-8")
    check_public_hygiene(f"archive_scope_{plat}", scope_txt)
    if plat == "macos-arm64":
        if "GLIBC_" in scope_txt or "NOT Apple Developer ID signed" not in scope_txt or "NOT Apple notarized" not in scope_txt:
            raise SystemExit("FAIL: macOS PREBUILT-SCOPE.txt failed platform scope policy")
    elif f"GLIBC_{linux_glibc}" not in scope_txt:
        raise SystemExit("FAIL: Linux PREBUILT-SCOPE.txt missing measured GLIBC version")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--artifacts-dir", required=True)
    p.add_argument("--release-version", required=True)
    p.add_argument("--control-workflow-path", required=True)
    p.add_argument("--control-workflow-ref", required=True)
    p.add_argument("--control-workflow-sha", required=True)
    p.add_argument("--product-git-commit", required=True)
    p.add_argument("--product-git-tree-oid", required=True)
    p.add_argument("--complete-source-tree-sha256", required=True)
    p.add_argument("--complete-source-tarball-sha256", required=True)
    p.add_argument("--complete-source-tarball-bytes", required=True, type=int)
    p.add_argument("--source-date-epoch", required=True, type=int)
    p.add_argument("--cargo-lock-sha256", required=True)
    p.add_argument("--expected-filtered-source-tarball-sha256", required=True)
    p.add_argument("--expected-filtered-source-tarball-bytes", required=True, type=int)
    p.add_argument("--expected-filtered-source-tree-sha256", required=True)
    p.add_argument("--filtered-source-tarball", required=True)
    p.add_argument("--lockfile-sbom", required=True)
    p.add_argument("--mac-archive", required=True)
    p.add_argument("--mac-binary-sha256", required=True)
    p.add_argument("--mac-sbom", required=True)
    p.add_argument("--mac-env-receipt", required=True)
    p.add_argument("--mac-repro-report", required=True)
    p.add_argument("--linux-archive", required=True)
    p.add_argument("--linux-binary-sha256", required=True)
    p.add_argument("--linux-sbom", required=True)
    p.add_argument("--linux-env-receipt", required=True)
    p.add_argument("--linux-repro-report", required=True)
    p.add_argument("--max-glibc-version", default="2.39")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--github-output")
    args = p.parse_args()

    if not (1 <= len(args.release_version) <= 64):
        raise SystemExit("FAIL: Invalid release-version length")
    if not WORKFLOW_PATH_RE.match(args.control_workflow_path):
        raise SystemExit("FAIL: Invalid control-workflow-path syntax")
    if not WORKFLOW_REF_RE.match(args.control_workflow_ref):
        raise SystemExit("FAIL: Invalid control-workflow-ref syntax")
    if args.source_date_epoch < 0 or args.complete_source_tarball_bytes < 1 or args.expected_filtered_source_tarball_bytes < 1:
        raise SystemExit("FAIL: Invalid non-negative/positive integer pin")
    if not GLIBC_STR_RE.match(args.max_glibc_version):
        raise SystemExit("FAIL: Invalid max-glibc-version format")

    for label, val, rx in [
        ("control-workflow-sha", args.control_workflow_sha, HEX40_RE),
        ("product-git-commit", args.product_git_commit, HEX40_RE),
        ("product-git-tree-oid", args.product_git_tree_oid, HEX40_RE),
        ("complete-source-tree-sha256", args.complete_source_tree_sha256, HEX64_RE),
        ("complete-source-tarball-sha256", args.complete_source_tarball_sha256, HEX64_RE),
        ("cargo-lock-sha256", args.cargo_lock_sha256, HEX64_RE),
        ("expected-filtered-source-tarball-sha256", args.expected_filtered_source_tarball_sha256, HEX64_RE),
        ("expected-filtered-source-tree-sha256", args.expected_filtered_source_tree_sha256, HEX64_RE),
        ("mac-binary-sha256", args.mac_binary_sha256, HEX64_RE),
        ("linux-binary-sha256", args.linux_binary_sha256, HEX64_RE),
    ]:
        if not rx.match(val):
            raise SystemExit(f"FAIL: Invalid {label}")

    if args.complete_source_tarball_sha256 == args.expected_filtered_source_tarball_sha256:
        raise SystemExit("FAIL: Complete and filtered source tarball SHA-256 pins must be strictly distinct")
    if args.complete_source_tree_sha256 == args.expected_filtered_source_tree_sha256:
        raise SystemExit("FAIL: Complete and filtered source tree SHA-256 pins must be strictly distinct")

    parsed = {
        "src": parse_name_sha(args.filtered_source_tarball),
        "lock_sbom": parse_name_sha(args.lockfile_sbom),
        "mac_arch": parse_name_sha(args.mac_archive),
        "mac_sbom": parse_name_sha(args.mac_sbom),
        "mac_env": parse_name_sha(args.mac_env_receipt),
        "mac_repro": parse_name_sha(args.mac_repro_report),
        "linux_arch": parse_name_sha(args.linux_archive),
        "linux_sbom": parse_name_sha(args.linux_sbom),
        "linux_env": parse_name_sha(args.linux_env_receipt),
        "linux_repro": parse_name_sha(args.linux_repro_report),
    }
    if parsed["src"][0] == COMPLETE_SOURCE_TARBALL_NAME:
        raise SystemExit("FAIL: Unfiltered complete source tarball filename rejected as downloadable artifact")
    if parsed["src"][1] != args.expected_filtered_source_tarball_sha256:
        raise SystemExit("FAIL: Filtered source tarball SHA-256 does not match pinned expected-filtered-source-tarball-sha256")
    expected_map = {name: sha for name, sha in parsed.values()}
    if len(expected_map) != len(parsed):
        raise SystemExit("FAIL: Duplicate artifact filename across inputs")

    artifacts_dir = Path(args.artifacts_dir)
    verified = verify_exact_inventory_and_digests(artifacts_dir, expected_map)

    src_fn = parsed["src"][0]
    if verified[src_fn][1] != args.expected_filtered_source_tarball_bytes:
        raise SystemExit("FAIL: Filtered source tarball byte length mismatch")
    validate_filtered_source_archive(
        verified[src_fn][0],
        args.expected_filtered_source_tree_sha256,
        args.cargo_lock_sha256,
    )

    for key in ("lock_sbom", "mac_sbom", "linux_sbom"):
        fn = parsed[key][0]
        check_public_hygiene(fn, verified[fn][0].read_text(encoding="utf-8"), allow_purl=True)
    for key in ("mac_env", "mac_repro", "linux_env", "linux_repro"):
        fn = parsed[key][0]
        check_public_hygiene(fn, verified[fn][0].read_text(encoding="utf-8"), allow_purl=False)

    mac_env_bytes = verified[parsed["mac_env"][0]][0].read_bytes()
    mac_rep_bytes = verified[parsed["mac_repro"][0]][0].read_bytes()
    lin_env_bytes = verified[parsed["linux_env"][0]][0].read_bytes()
    lin_rep_bytes = verified[parsed["linux_repro"][0]][0].read_bytes()

    validate_env_receipt("macos-arm64", json.loads(mac_env_bytes.decode("utf-8")))
    validate_env_receipt("linux-x86_64", json.loads(lin_env_bytes.decode("utf-8")))
    mac_local_status, _ = validate_repro_report("macos-arm64", json.loads(mac_rep_bytes.decode("utf-8")), args.mac_binary_sha256, args.max_glibc_version)
    _, linux_glibc = validate_repro_report("linux-x86_64", json.loads(lin_rep_bytes.decode("utf-8")), args.linux_binary_sha256, args.max_glibc_version)

    filtered_src_sha = parsed["src"][1]
    validate_cyclonedx_sbom(
        json.loads(verified[parsed["lock_sbom"][0]][0].read_text(encoding="utf-8")),
        "lockfile_full_graph", args.product_git_commit, args.product_git_tree_oid,
        args.complete_source_tarball_sha256, src_fn, filtered_src_sha, args.cargo_lock_sha256,
    )
    validate_cyclonedx_sbom(
        json.loads(verified[parsed["mac_sbom"][0]][0].read_text(encoding="utf-8")),
        "macos_arm64_target_filtered", args.product_git_commit, args.product_git_tree_oid,
        args.complete_source_tarball_sha256, src_fn, filtered_src_sha, args.cargo_lock_sha256,
        expected_triple="aarch64-apple-darwin", expected_bin_sha=args.mac_binary_sha256,
    )
    validate_cyclonedx_sbom(
        json.loads(verified[parsed["linux_sbom"][0]][0].read_text(encoding="utf-8")),
        "linux_x86_64_target_filtered", args.product_git_commit, args.product_git_tree_oid,
        args.complete_source_tarball_sha256, src_fn, filtered_src_sha, args.cargo_lock_sha256,
        expected_triple="x86_64-unknown-linux-gnu", expected_bin_sha=args.linux_binary_sha256,
    )

    validate_prebuilt_archive(
        verified[parsed["mac_arch"][0]][0], "macos-arm64", args.mac_binary_sha256, mac_env_bytes, mac_rep_bytes,
    )
    validate_prebuilt_archive(
        verified[parsed["linux_arch"][0]][0], "linux-x86_64", args.linux_binary_sha256, lin_env_bytes, lin_rep_bytes, linux_glibc=linux_glibc,
    )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Emit honest UNSIGNED_VALIDATION_RECORD binding ONLY the exact 10 uploaded artifacts as subjects
    prov_name = "taintlock-v5.1-unsigned-validation-provenance.json"
    prov_doc = {
        "record_type": "taintlock-unsigned-validation-record/v1",
        "signed": False,
        "slsa_certified": False,
        "timestamps_omitted_for_determinism": True,
        "builder": {
            "id": f"https://github.com/karank2512/taintlock/{args.control_workflow_path}",
            "control_workflow_ref": args.control_workflow_ref,
            "control_workflow_git_sha": args.control_workflow_sha,
        },
        "product_source": {
            "repository": "https://github.com/karank2512/taintlock",
            "product_git_commit": args.product_git_commit,
            "product_git_tree_oid": args.product_git_tree_oid,
            "complete_source_tree_sha256": args.complete_source_tree_sha256,
            "complete_source_tarball_sha256": args.complete_source_tarball_sha256,
            "complete_source_tarball_bytes": args.complete_source_tarball_bytes,
            "complete_source_file_count": COMPLETE_SOURCE_FILE_COUNT,
            "complete_source_uploaded": False,
            "omitted_from_downloadable_artifacts": ["SECURITY.md"],
            "source_date_epoch": args.source_date_epoch,
            "cargo_lock_sha256": args.cargo_lock_sha256,
        },
        "subjects": [
            {"name": fn, "bytes": verified[fn][1], "sha256": verified[fn][2]}
            for fn in sorted(expected_map.keys())
        ],
    }
    prov_bytes = (json.dumps(prov_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    check_public_hygiene(prov_name, prov_bytes.decode("utf-8"))
    prov_path = out_dir / prov_name
    prov_path.write_bytes(prov_bytes)
    os.chmod(prov_path, 0o600)
    prov_sha = hashlib.sha256(prov_bytes).hexdigest()

    def entry_for(key: str) -> Tuple[str, int, str]:
        fn = parsed[key][0]
        return fn, verified[fn][1], verified[fn][2]

    src_fn, src_b, src_s = entry_for("src")
    lock_sbom_fn, lock_sbom_b, lock_sbom_s = entry_for("lock_sbom")
    mac_arch_fn, mac_arch_b, mac_arch_s = entry_for("mac_arch")
    mac_sbom_fn, mac_sbom_b, mac_sbom_s = entry_for("mac_sbom")
    mac_env_fn, mac_env_b, mac_env_s = entry_for("mac_env")
    mac_rep_fn, mac_rep_b, mac_rep_s = entry_for("mac_repro")
    lin_arch_fn, lin_arch_b, lin_arch_s = entry_for("linux_arch")
    lin_sbom_fn, lin_sbom_b, lin_sbom_s = entry_for("linux_sbom")
    lin_env_fn, lin_env_b, lin_env_s = entry_for("linux_env")
    lin_rep_fn, lin_rep_b, lin_rep_s = entry_for("linux_repro")

    manifest = {
        "schema_version": "taintlock-unsigned-validation-manifest/v2",
        "project": "taintlock",
        "release_version": args.release_version,
        "mode": "unsigned_validation_only",
        "control": {
            "workflow_path": args.control_workflow_path,
            "workflow_ref": args.control_workflow_ref,
            "workflow_git_sha": args.control_workflow_sha,
        },
        "source": {
            "repository": "karank2512/taintlock",
            "product_git_commit": args.product_git_commit,
            "product_git_tree_oid": args.product_git_tree_oid,
            "complete_source_tree_sha256": args.complete_source_tree_sha256,
            "complete_source_tarball_sha256": args.complete_source_tarball_sha256,
            "complete_source_tarball_bytes": args.complete_source_tarball_bytes,
            "complete_source_file_count": COMPLETE_SOURCE_FILE_COUNT,
            "complete_source_uploaded": False,
            "source_date_epoch": args.source_date_epoch,
            "cargo_lock_sha256": args.cargo_lock_sha256,
        },
        "filtered_source_archive": {
            "filename": src_fn,
            "bytes": src_b,
            "sha256": src_s,
            "filtered_source_tree_sha256": args.expected_filtered_source_tree_sha256,
            "included_file_count": FILTERED_SOURCE_FILE_COUNT,
            "omitted_paths": ["SECURITY.md"],
            "legal_notices_preserved": True,
            "kind": "filtered_derivative_source_tarball",
        },
        "release_archives": [
            {
                "filename": mac_arch_fn,
                "bytes": mac_arch_b,
                "sha256": mac_arch_s,
                "kind": "optional_prebuilt_archive",
                "platform": "macos-arm64",
                "target_triple": "aarch64-apple-darwin",
                "binary_sha256": args.mac_binary_sha256,
                "reproducibility_verdict": "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER",
                "local_baseline_comparison": mac_local_status,
                "artifact_scope": "optional_prebuilt_unsigned_default_adhoc_only_no_apple_developer_id_no_notarization",
            },
            {
                "filename": lin_arch_fn,
                "bytes": lin_arch_b,
                "sha256": lin_arch_s,
                "kind": "optional_prebuilt_archive",
                "platform": "linux-x86_64",
                "target_triple": "x86_64-unknown-linux-gnu",
                "binary_sha256": args.linux_binary_sha256,
                "reproducibility_verdict": "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER",
                "glibc_max_version": linux_glibc,
                "artifact_scope": "optional_prebuilt_unsigned_dynamic_elf_glibc_audited",
            },
        ],
        "sboms": [
            {"filename": lock_sbom_fn, "bytes": lock_sbom_b, "sha256": lock_sbom_s, "format": "CycloneDX-1.5-JSON", "scope": "lockfile_full_graph"},
            {"filename": mac_sbom_fn, "bytes": mac_sbom_b, "sha256": mac_sbom_s, "format": "CycloneDX-1.5-JSON", "scope": "macos_arm64_target_filtered"},
            {"filename": lin_sbom_fn, "bytes": lin_sbom_b, "sha256": lin_sbom_s, "format": "CycloneDX-1.5-JSON", "scope": "linux_x86_64_target_filtered"},
        ],
        "receipts": [
            {"filename": mac_env_fn, "bytes": mac_env_b, "sha256": mac_env_s, "kind": "env_receipt", "platform": "macos-arm64"},
            {"filename": mac_rep_fn, "bytes": mac_rep_b, "sha256": mac_rep_s, "kind": "repro_report", "platform": "macos-arm64"},
            {"filename": lin_env_fn, "bytes": lin_env_b, "sha256": lin_env_s, "kind": "env_receipt", "platform": "linux-x86_64"},
            {"filename": lin_rep_fn, "bytes": lin_rep_b, "sha256": lin_rep_s, "kind": "repro_report", "platform": "linux-x86_64"},
        ],
        "provenance": [
            {
                "filename": prov_name,
                "bytes": len(prov_bytes),
                "sha256": prov_sha,
                "format": "taintlock-unsigned-validation-record/v1",
                "signed_status": "unsigned_validation_only_not_signed",
            }
        ],
        "explicit_non_claims": {
            "signed": False,
            "slsa_certified": False,
            "apple_developer_id_signed": False,
            "apple_notarized": False,
            "cross_host_raw_binary_repro_claimed": False,
            "windows_supported": False,
            "security_md_redistributed_in_artifacts": False,
        },
    }

    enc1 = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    enc2 = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if enc1 != enc2:
        raise SystemExit("FAIL: Unsigned manifest serialization not deterministic")
    check_public_hygiene("unsigned_manifest", enc1.decode("utf-8"))

    manifest_name = "taintlock-v5.1-unsigned-validation-manifest.json"
    manifest_path = out_dir / manifest_name
    manifest_path.write_bytes(enc1)
    os.chmod(manifest_path, 0o600)
    manifest_sha = hashlib.sha256(enc1).hexdigest()

    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as f:
            f.write(f"manifest_name={manifest_name}\n")
            f.write(f"manifest_sha256={manifest_sha}\n")
            f.write(f"manifest_bytes={len(enc1)}\n")
            f.write(f"provenance_name={prov_name}\n")
            f.write(f"provenance_sha256={prov_sha}\n")

    print(f"UNSIGNED_MANIFEST_ASSEMBLED_OK name={manifest_name} bytes={len(enc1)} sha256={manifest_sha} prov={prov_sha}")


if __name__ == "__main__":
    main()
