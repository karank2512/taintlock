#!/usr/bin/env python3
"""Track A (Unsigned-Only R2e) — Unified fail-closed verifier for unsigned validation manifests,
downloaded filtered derivative source archive (enforcing zero SECURITY.md, exact 87-file filtered
tree parity, and 87-member hygiene), receipts, SBOMs (complete + filtered bindings), prebuilt
archives (with nested-archive screening), and unsigned validation provenance records.

Enforces the exact same closed-object schema and cross-evidence policy as
schemas/unsigned-validation-manifest-v2.schema.json and assemble_unsigned_manifest.py.
Explicitly reports UNSIGNED_VALIDATION_MANIFEST_VERIFIED_ONLY (NOT SIGNED).
Python 3 stdlib only (run with: python3 -I -B).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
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
MAC_SCOPE_CONST = "optional_prebuilt_unsigned_default_adhoc_only_no_apple_developer_id_no_notarization"
LINUX_SCOPE_CONST = "optional_prebuilt_unsigned_dynamic_elf_glibc_audited"
REQUIRED_SBOM_SCOPES = frozenset({"lockfile_full_graph", "macos_arm64_target_filtered", "linux_x86_64_target_filtered"})
REQUIRED_PLATFORMS = frozenset({"macos-arm64", "linux-x86_64"})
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
PROV_DOC_KEYS = frozenset({
    "record_type", "signed", "slsa_certified", "timestamps_omitted_for_determinism",
    "builder", "product_source", "subjects",
})
PROV_BUILDER_KEYS = frozenset({"id", "control_workflow_ref", "control_workflow_git_sha"})
PROV_SOURCE_KEYS = frozenset({
    "repository", "product_git_commit", "product_git_tree_oid",
    "complete_source_tree_sha256", "complete_source_tarball_sha256", "complete_source_tarball_bytes",
    "complete_source_file_count", "complete_source_uploaded", "omitted_from_downloadable_artifacts",
    "source_date_epoch", "cargo_lock_sha256",
})

TOP_KEYS = frozenset({
    "schema_version", "project", "release_version", "mode", "control", "source",
    "filtered_source_archive", "release_archives", "sboms", "receipts", "provenance", "explicit_non_claims",
})
CONTROL_KEYS = frozenset({"workflow_path", "workflow_ref", "workflow_git_sha"})
SOURCE_KEYS = frozenset({
    "repository", "product_git_commit", "product_git_tree_oid",
    "complete_source_tree_sha256", "complete_source_tarball_sha256", "complete_source_tarball_bytes",
    "complete_source_file_count", "complete_source_uploaded", "source_date_epoch", "cargo_lock_sha256",
})
FILTERED_SRC_ARCHIVE_KEYS = frozenset({
    "filename", "bytes", "sha256", "filtered_source_tree_sha256",
    "included_file_count", "omitted_paths", "legal_notices_preserved", "kind",
})
MAC_ARCHIVE_KEYS = frozenset({
    "filename", "bytes", "sha256", "kind", "platform", "target_triple",
    "binary_sha256", "reproducibility_verdict", "local_baseline_comparison", "artifact_scope",
})
LINUX_ARCHIVE_KEYS = frozenset({
    "filename", "bytes", "sha256", "kind", "platform", "target_triple",
    "binary_sha256", "reproducibility_verdict", "glibc_max_version", "artifact_scope",
})
SBOM_KEYS = frozenset({"filename", "bytes", "sha256", "format", "scope"})
RECEIPT_KEYS = frozenset({"filename", "bytes", "sha256", "kind", "platform"})
PROV_ENTRY_KEYS = frozenset({"filename", "bytes", "sha256", "format", "signed_status"})
NON_CLAIM_KEYS = frozenset({
    "signed", "slsa_certified", "apple_developer_id_signed", "apple_notarized",
    "cross_host_raw_binary_repro_claimed", "windows_supported", "security_md_redistributed_in_artifacts",
})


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


def assert_closed_dict(obj: object, expected_keys: frozenset[str], label: str) -> dict:
    if not isinstance(obj, dict) or set(obj.keys()) != expected_keys:
        raise SystemExit(f"FAIL[V5_CLOSED_SCHEMA_MISMATCH]: {label}")
    return obj


def assert_safe_basename(name: object) -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or not SAFE_BASENAME_RE.match(name)
        or is_forbidden_security_md_path(name)
    ):
        raise SystemExit(f"FAIL[V4_UNSAFE_FILENAME]: {name!r}")
    return name


def assert_pos_int(val: object, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise SystemExit(f"FAIL[V1_INVALID_INT]: {label}")
    return val


def check_public_hygiene(label: str, text: str, *, allow_purl: bool = False) -> None:
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(text):
            if allow_purl and pat_name == "email_address" and "pkg:cargo/" in text[max(0, m.start() - 32):m.start()]:
                continue
            raise SystemExit(f"FAIL[V6_HYGIENE_VIOLATION]: category={pat_name} in {label} (match redacted)")


def screen_binary_bytes_hygiene(label: str, data: bytes) -> None:
    extracted = "\n".join(m.group(0).decode("ascii") for m in PRINTABLE_ASCII_RE.finditer(data))
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(extracted):
            if pat_name == "email_address" and m.group(0) in ALLOWED_BINARY_UPSTREAM_EMAILS:
                continue
            raise SystemExit(f"FAIL[V6_BINARY_HYGIENE_VIOLATION]: category={pat_name} in {label} (match redacted)")


def screen_filtered_source_member(label: str, rel_path: str, data: bytes) -> None:
    if is_forbidden_security_md_path(rel_path):
        raise SystemExit(f"FAIL[V4_FORBIDDEN_SECURITY_MD_MEMBER]: {label}:{rel_path}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit(f"FAIL[V6_NON_UTF8_SOURCE_MEMBER]: {label}:{rel_path}: {exc}")
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
            for m in pat.finditer(line):
                expected_hash = ALLOWED_FILTERED_SOURCE_FIXTURES.get((rel_path, lineno, pat_name))
                if expected_hash and sha256_bytes(m.group(0).encode("utf-8")) == expected_hash:
                    continue
                raise SystemExit(
                    f"FAIL[V6_HYGIENE_VIOLATION]: category={pat_name} in {label}:{rel_path}:{lineno} (match redacted)"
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
        raise SystemExit(f"FAIL[V4_ARCHIVE_NESTING_LIMIT]: {label}")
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
                    raise SystemExit(f"FAIL[V4_EMPTY_NESTED_TAR]: {label}")
                for m in members:
                    if m.name in seen or "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                        raise SystemExit(f"FAIL[V4_UNSAFE_NESTED_TAR_MEMBER]: {label}:{m.name}")
                    seen.add(m.name)
                    if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                        raise SystemExit(f"FAIL[V4_FORBIDDEN_SECURITY_MD_MEMBER]: {label}:{m.name}")
                    if not (m.isfile() or m.isdir()):
                        raise SystemExit(f"FAIL[V4_UNSAFE_NESTED_TAR_MEMBER]: {label}:{m.name}")
                    if m.isfile():
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            raise SystemExit(f"FAIL[V4_UNREADABLE_TAR_MEMBER]: {label}:{m.name}")
                        files[m.name] = fobj.read()
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(f"FAIL[V4_CORRUPT_NESTED_ARCHIVE]: {label}: {exc}")
    elif kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
                infos = zf.infolist()
                if not infos:
                    raise SystemExit(f"FAIL[V4_EMPTY_NESTED_ZIP]: {label}")
                for zi in infos:
                    if zi.filename in seen or "\\" in zi.filename or zi.filename.startswith("/") or ".." in zi.filename.split("/"):
                        raise SystemExit(f"FAIL[V4_UNSAFE_NESTED_ZIP_MEMBER]: {label}:{zi.filename}")
                    seen.add(zi.filename)
                    if is_forbidden_security_md_path(zi.filename):
                        raise SystemExit(f"FAIL[V4_FORBIDDEN_SECURITY_MD_MEMBER]: {label}:{zi.filename}")
                    if zi.flag_bits & 0x1:
                        raise SystemExit(f"FAIL[V4_ENCRYPTED_NESTED_ZIP]: {label}:{zi.filename}")
                    unix_mode = (zi.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000 or unix_mode not in (0, 0o100000, 0o040000):
                        raise SystemExit(f"FAIL[V4_UNSAFE_NESTED_ZIP_MEMBER]: {label}:{zi.filename}")
                    if not zi.is_dir():
                        files[zi.filename] = zf.read(zi)
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(f"FAIL[V4_CORRUPT_NESTED_ARCHIVE]: {label}: {exc}")

    for m_name, m_bytes in sorted(files.items()):
        if detect_archive_kind(m_name, m_bytes) is not None:
            inspect_nested_archive(f"{label}!{m_name}", m_name, m_bytes, depth + 1)
            continue
        try:
            txt = m_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SystemExit(f"FAIL[V4_NON_UTF8_NESTED_MEMBER]: {label}:{m_name}: {exc}")
        if m_name.lower().endswith(".json"):
            try:
                json.loads(txt)
            except Exception as exc:
                raise SystemExit(f"FAIL[V1_INVALID_NESTED_JSON]: {label}:{m_name}: {exc}")
        check_public_hygiene(f"{label}:{m_name}", txt, allow_purl=False)


def validate_filtered_source_tar(archive_path: Path, exp_filtered_tree_sha: str, exp_lock_sha: str) -> None:
    seen: Set[str] = set()
    roots: Set[str] = set()
    rel_files: Dict[str, bytes] = {}
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            if not members:
                raise SystemExit("FAIL[V4_EMPTY_FILTERED_SOURCE_TAR]")
            for m in members:
                if m.name in seen or "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                    raise SystemExit(f"FAIL[V4_UNSAFE_TAR_MEMBER]: filtered_source:{m.name}")
                seen.add(m.name)
                if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                    raise SystemExit(f"FAIL[V4_FORBIDDEN_SECURITY_MD_MEMBER]: filtered_source:{m.name}")
                if not (m.isfile() or m.isdir()):
                    raise SystemExit(f"FAIL[V4_UNSAFE_TAR_MEMBER]: filtered_source:{m.name}")
                parts = m.name.split("/", 1)
                roots.add(parts[0])
                if m.isfile():
                    if len(parts) != 2:
                        raise SystemExit(f"FAIL[V4_UNSAFE_TAR_ROOT_FILE]: filtered_source:{m.name}")
                    f = tf.extractfile(m)
                    if f is None:
                        raise SystemExit(f"FAIL[V4_UNREADABLE_TAR_MEMBER]: filtered_source:{m.name}")
                    rel_files[parts[1]] = f.read()
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"FAIL[V4_CORRUPT_FILTERED_SOURCE_TAR]: {exc}")

    if len(roots) != 1:
        raise SystemExit("FAIL[V4_FILTERED_SOURCE_ROOTS]")
    if len(rel_files) != FILTERED_SOURCE_FILE_COUNT:
        raise SystemExit(f"FAIL[V6_FILTERED_SOURCE_COUNT]: actual={len(rel_files)} expected={FILTERED_SOURCE_FILE_COUNT}")
    for req in REQUIRED_LEGAL_AND_BUILD_PATHS:
        if req not in rel_files:
            raise SystemExit(f"FAIL[V6_FILTERED_SOURCE_MISSING_REQUIRED]: {req}")
    if sha256_bytes(rel_files["Cargo.lock"]) != exp_lock_sha:
        raise SystemExit("FAIL[V1_FILTERED_SOURCE_LOCK_MISMATCH]")
    tree_lines = "".join(f"{sha256_bytes(data)}  {rel}\n" for rel, data in sorted(rel_files.items()))
    if sha256_bytes(tree_lines.encode("utf-8")) != exp_filtered_tree_sha:
        raise SystemExit("FAIL[V1_FILTERED_SOURCE_TREE_MISMATCH]")
    for rel, data in sorted(rel_files.items()):
        if detect_archive_kind(rel, data) is not None:
            inspect_nested_archive(f"{archive_path.name}!{rel}", rel, data, depth=1)
        else:
            screen_filtered_source_member(archive_path.name, rel, data)


def validate_env_receipt(plat: str, env_obj: dict) -> None:
    expected_runner = "macos-26" if plat == "macos-arm64" else "ubuntu-24.04"
    expected_triple = "aarch64-apple-darwin" if plat == "macos-arm64" else "x86_64-unknown-linux-gnu"
    if env_obj.get("runner_label") != expected_runner or env_obj.get("target_triple") != expected_triple:
        raise SystemExit(f"FAIL[V6_ENV_RECEIPT_MISMATCH]: {plat}")
    for req in ("rustc_vV", "cargo_V", "cc_bin", "uname_srm"):
        if not str(env_obj.get(req) or "").strip():
            raise SystemExit(f"FAIL[V6_ENV_RECEIPT_INCOMPLETE]: {plat}:{req}")
    if plat == "macos-arm64":
        if env_obj.get("apple_developer_id_signed") is not False or env_obj.get("apple_notarized") is not False:
            raise SystemExit("FAIL[V5_MAC_ENV_CLAIM_VIOLATION]")
        if env_obj.get("signature_mode") != "default_linker_adhoc_codesign_only":
            raise SystemExit("FAIL[V5_MAC_ENV_SIGMODE_VIOLATION]")
    else:
        probes = env_obj.get("c_asm_flag_probes")
        if not isinstance(probes, dict) or probes.get("ffile_prefix_map") != "SUPPORTED_C_AND_S":
            raise SystemExit("FAIL[V6_LINUX_ENV_PROBE_MISSING]")


def validate_repro_report(plat: str, rep: dict, exp_bin: str, exp_mac_status: str, exp_linux_glibc: str, max_glibc: str) -> None:
    if rep.get("platform") != plat or rep.get("verdict") != "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER":
        raise SystemExit(f"FAIL[V5_REPRO_VERDICT_MISMATCH]: {plat}")
    for pair_key in ("equal_length_pair", "unequal_length_pair"):
        pair = rep.get(pair_key)
        if not isinstance(pair, dict) or pair.get("equal") is not True or pair.get("diff_count") != 0:
            raise SystemExit(f"FAIL[V5_REPRO_PAIR_FAILED]: {plat}:{pair_key}")
        if pair.get("sha256_a") != exp_bin or pair.get("sha256_b") != exp_bin:
            raise SystemExit(f"FAIL[V5_REPRO_BINARY_HASH_MISMATCH]: {plat}:{pair_key}")
    smoke = rep.get("m5_smoke")
    if (
        not isinstance(smoke, dict)
        or smoke.get("m5_shared") != "PASS"
        or not str(smoke.get("version_stdout") or "").startswith("taintlock")
        or smoke.get("pending_list_json_empty") is not True
        or smoke.get("platform_checks") != "PASS"
        or smoke.get("host_path_leaks") != 0
    ):
        raise SystemExit(f"FAIL[V5_REPRO_M5_FAILED]: {plat}")
    if plat == "macos-arm64":
        lbc = rep.get("local_baseline_comparison") or {}
        actual_status = str(lbc.get("status") or "")
        if actual_status != exp_mac_status or actual_status not in ALLOWED_MAC_BASELINE_STATUSES:
            raise SystemExit("FAIL[V5_MAC_BASELINE_STATUS_MISMATCH]")
        if actual_status != "NO_LOCAL_BASELINE_CONFIGURED":
            if lbc.get("actual_sha256") != exp_bin:
                raise SystemExit("FAIL[V5_MAC_BASELINE_ACTUAL_HASH_MISMATCH]")
            if actual_status == "MATCHED_TOOLCHAIN_CROSS_HOST_BIT_IDENTICAL" and lbc.get("local_baseline_sha256") != exp_bin:
                raise SystemExit("FAIL[V5_MAC_BASELINE_MATCHED_HASH_MISMATCH]")
    else:
        actual_glibc = str(rep.get("glibc_max_version") or "")
        if actual_glibc != exp_linux_glibc or not GLIBC_STR_RE.match(actual_glibc) or parse_ver(actual_glibc) > parse_ver(max_glibc):
            raise SystemExit("FAIL[V5_LINUX_GLIBC_MISMATCH]")


def validate_sbom(
    sbom: dict,
    scope: str,
    commit: str,
    tree: str,
    complete_src_sha: str,
    filtered_src_name: str,
    filtered_src_sha: str,
    lock_sha: str,
    triple: str = "",
    bin_sha: str = "",
) -> None:
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        raise SystemExit(f"FAIL[V6_SBOM_FORMAT]: {scope}")
    comp = (sbom.get("metadata") or {}).get("component") or {}
    if comp.get("name") != "taintlock":
        raise SystemExit(f"FAIL[V6_SBOM_ROOT]: {scope}")
    if not isinstance(sbom.get("components"), list) or not isinstance(sbom.get("dependencies"), list) or not sbom["dependencies"]:
        raise SystemExit(f"FAIL[V6_SBOM_EMPTY_GRAPH]: {scope}")
    props = {p.get("name"): p.get("value") for p in comp.get("properties", []) if isinstance(p, dict)}
    if (
        props.get("taintlock:sbom_scope") != scope
        or props.get("taintlock:product_git_commit") != commit
        or props.get("taintlock:product_git_tree_oid") != tree
        or props.get("taintlock:complete_source_tarball_sha256") != complete_src_sha
        or props.get("taintlock:filtered_source_tarball") != filtered_src_name
        or props.get("taintlock:filtered_source_tarball_sha256") != filtered_src_sha
        or props.get("taintlock:omitted_from_artifacts") != "SECURITY.md"
        or props.get("taintlock:cargo_lock_sha256") != lock_sha
    ):
        raise SystemExit(f"FAIL[V6_SBOM_BINDING_MISMATCH]: {scope}")
    if scope != "lockfile_full_graph":
        if (
            props.get("taintlock:sbom_dep_kinds") != "normal+build_excluding_dev"
            or props.get("taintlock:target_triple") != triple
            or props.get("taintlock:binary_sha256") != bin_sha
        ):
            raise SystemExit(f"FAIL[V6_TARGET_SBOM_MISMATCH]: {scope}")


def validate_prebuilt_tar(archive_path: Path, plat: str, exp_bin_sha: str, exp_env: bytes, exp_rep: bytes, linux_glibc: str = "") -> None:
    seen: Set[str] = set()
    roots: Set[str] = set()
    dirs: Set[str] = set()
    files: Dict[str, bytes] = {}
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            members = tf.getmembers()
            if not members:
                raise SystemExit(f"FAIL[V4_EMPTY_TAR]: {plat}")
            for m in members:
                if m.name in seen or "\\" in m.name or m.name.startswith("/") or ".." in m.name.split("/"):
                    raise SystemExit(f"FAIL[V4_UNSAFE_TAR_MEMBER]: {plat}:{m.name}")
                if is_forbidden_security_md_path(m.name) or (m.linkname and is_forbidden_security_md_path(m.linkname)):
                    raise SystemExit(f"FAIL[V4_FORBIDDEN_SECURITY_MD_MEMBER]: {plat}:{m.name}")
                if not (m.isfile() or m.isdir()):
                    raise SystemExit(f"FAIL[V4_UNSAFE_TAR_MEMBER]: {plat}:{m.name}")
                seen.add(m.name)
                parts = m.name.split("/", 1)
                roots.add(parts[0])
                if m.isdir():
                    dirs.add(m.name.rstrip("/"))
                elif m.isfile():
                    if len(parts) != 2:
                        raise SystemExit(f"FAIL[V4_UNSAFE_TAR_ROOT_FILE]: {plat}:{m.name}")
                    f = tf.extractfile(m)
                    if f is None:
                        raise SystemExit(f"FAIL[V4_UNREADABLE_TAR_MEMBER]: {plat}:{m.name}")
                    data = f.read()
                    if detect_archive_kind(parts[1], data) is not None:
                        inspect_nested_archive(f"{archive_path.name}!{parts[1]}", parts[1], data, depth=1)
                        raise SystemExit(f"FAIL[V4_DISALLOWED_NESTED_ARCHIVE]: {plat}:{parts[1]}")
                    files[parts[1]] = data
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"FAIL[V4_CORRUPT_PREBUILT_TAR]: {plat}: {exc}")
    if len(roots) != 1:
        raise SystemExit(f"FAIL[V4_PREBUILT_TAR_ROOTS]: {plat}")
    root_name = next(iter(roots))
    if dirs != {root_name, f"{root_name}/bin"} or set(files.keys()) != {"bin/taintlock", "PREBUILT-SCOPE.txt", "env-receipt.json", "repro-report.json"}:
        raise SystemExit(f"FAIL[V4_PREBUILT_TAR_STRUCTURE]: {plat}")
    if hashlib.sha256(files["bin/taintlock"]).hexdigest() != exp_bin_sha:
        raise SystemExit(f"FAIL[V1_ARCHIVE_BINARY_HASH_MISMATCH]: {plat}")
    screen_binary_bytes_hygiene(f"archive_binary_{plat}", files["bin/taintlock"])
    if files["env-receipt.json"] != exp_env or files["repro-report.json"] != exp_rep:
        raise SystemExit(f"FAIL[V1_ARCHIVE_RECEIPT_MISMATCH]: {plat}")
    scope_txt = files["PREBUILT-SCOPE.txt"].decode("utf-8")
    check_public_hygiene(f"archive_scope_{plat}", scope_txt)
    if plat == "macos-arm64":
        if "GLIBC_" in scope_txt or "NOT Apple Developer ID signed" not in scope_txt or "NOT Apple notarized" not in scope_txt:
            raise SystemExit("FAIL[V5_MAC_SCOPE_TEXT_VIOLATION]")
    elif f"GLIBC_{linux_glibc}" not in scope_txt:
        raise SystemExit("FAIL[V5_LINUX_SCOPE_TEXT_VIOLATION]")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", required=True)
    p.add_argument("--artifacts-dir", required=True)
    p.add_argument("--provenance-dir", required=True)
    p.add_argument("--expected-release-version", required=True)
    p.add_argument("--expected-control-workflow-path", required=True)
    p.add_argument("--expected-control-workflow-ref", required=True)
    p.add_argument("--expected-control-workflow-sha", required=True)
    p.add_argument("--expected-product-commit", required=True)
    p.add_argument("--expected-product-tree", required=True)
    p.add_argument("--expected-complete-source-tree-sha256", required=True)
    p.add_argument("--expected-complete-source-tarball-sha256", required=True)
    p.add_argument("--expected-complete-source-tarball-bytes", required=True, type=int)
    p.add_argument("--expected-source-date-epoch", required=True, type=int)
    p.add_argument("--expected-cargo-lock-sha256", required=True)
    p.add_argument("--expected-filtered-source-tarball-sha256", required=True)
    p.add_argument("--expected-filtered-source-tarball-bytes", required=True, type=int)
    p.add_argument("--expected-filtered-source-tree-sha256", required=True)
    p.add_argument("--max-glibc-version", default="2.39")
    args = p.parse_args()

    manifest_path = Path(args.manifest)
    artifacts_dir = Path(args.artifacts_dir)
    prov_dir = Path(args.provenance_dir)

    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise SystemExit("FAIL[V3_MISSING_OR_SYMLINK_MANIFEST]")
    if not artifacts_dir.is_dir() or artifacts_dir.is_symlink():
        raise SystemExit("FAIL[V4_INVALID_ARTIFACTS_DIR]")
    if not prov_dir.is_dir() or prov_dir.is_symlink():
        raise SystemExit("FAIL[V4_INVALID_PROVENANCE_DIR]")
    if args.expected_complete_source_tarball_sha256 == args.expected_filtered_source_tarball_sha256:
        raise SystemExit("FAIL[V5_DISTINCT_SOURCE_PINS_REQUIRED]")
    if args.expected_complete_source_tree_sha256 == args.expected_filtered_source_tree_sha256:
        raise SystemExit("FAIL[V5_DISTINCT_TREE_PINS_REQUIRED]")

    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
        check_public_hygiene("unsigned_manifest", manifest_text, allow_purl=False)
        m = json.loads(manifest_text)
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f"FAIL[V1_INVALID_JSON]: {exc}")

    # 1. Exact closed top-level schema & unsigned mode checks
    assert_closed_dict(m, TOP_KEYS, "manifest")
    if m["schema_version"] != "taintlock-unsigned-validation-manifest/v2" or m["project"] != "taintlock":
        raise SystemExit("FAIL[V5_SCHEMA_MISMATCH]")
    if m["mode"] != "unsigned_validation_only":
        raise SystemExit("FAIL[V5_MODE_MISMATCH]")
    if not isinstance(m["release_version"], str) or not (1 <= len(m["release_version"]) <= 64) or m["release_version"] != args.expected_release_version:
        raise SystemExit("FAIL[V5_VERSION_MISMATCH]")

    # 2. Control, authoritative complete frozen source pins, and filtered derivative archive binding
    ctrl = assert_closed_dict(m["control"], CONTROL_KEYS, "control")
    if not isinstance(ctrl["workflow_path"], str) or not WORKFLOW_PATH_RE.match(ctrl["workflow_path"]) or ctrl["workflow_path"] != args.expected_control_workflow_path:
        raise SystemExit("FAIL[V5_CONTROL_WORKFLOW_PATH_MISMATCH]")
    if not isinstance(ctrl["workflow_ref"], str) or not WORKFLOW_REF_RE.match(ctrl["workflow_ref"]) or ctrl["workflow_ref"] != args.expected_control_workflow_ref:
        raise SystemExit("FAIL[V5_CONTROL_WORKFLOW_REF_MISMATCH]")
    if not isinstance(ctrl["workflow_git_sha"], str) or not HEX40_RE.match(ctrl["workflow_git_sha"]) or ctrl["workflow_git_sha"] != args.expected_control_workflow_sha:
        raise SystemExit("FAIL[V5_CONTROL_SHA_MISMATCH]")

    src = assert_closed_dict(m["source"], SOURCE_KEYS, "source")
    if (
        src["repository"] != "karank2512/taintlock"
        or not isinstance(src["product_git_commit"], str) or not HEX40_RE.match(src["product_git_commit"]) or src["product_git_commit"] != args.expected_product_commit
        or not isinstance(src["product_git_tree_oid"], str) or not HEX40_RE.match(src["product_git_tree_oid"]) or src["product_git_tree_oid"] != args.expected_product_tree
        or not isinstance(src["complete_source_tree_sha256"], str) or not HEX64_RE.match(src["complete_source_tree_sha256"]) or src["complete_source_tree_sha256"] != args.expected_complete_source_tree_sha256
        or not isinstance(src["complete_source_tarball_sha256"], str) or not HEX64_RE.match(src["complete_source_tarball_sha256"]) or src["complete_source_tarball_sha256"] != args.expected_complete_source_tarball_sha256
        or isinstance(src["complete_source_tarball_bytes"], bool) or src["complete_source_tarball_bytes"] != args.expected_complete_source_tarball_bytes
        or isinstance(src["complete_source_file_count"], bool) or src["complete_source_file_count"] != COMPLETE_SOURCE_FILE_COUNT
        or src["complete_source_uploaded"] is not False
        or isinstance(src["source_date_epoch"], bool) or not isinstance(src["source_date_epoch"], int) or src["source_date_epoch"] < 0 or src["source_date_epoch"] != args.expected_source_date_epoch
        or not isinstance(src["cargo_lock_sha256"], str) or not HEX64_RE.match(src["cargo_lock_sha256"]) or src["cargo_lock_sha256"] != args.expected_cargo_lock_sha256
    ):
        raise SystemExit("FAIL[V5_SOURCE_PIN_MISMATCH]")

    filt_arch = assert_closed_dict(m["filtered_source_archive"], FILTERED_SRC_ARCHIVE_KEYS, "filtered_source_archive")
    filt_fn = assert_safe_basename(filt_arch["filename"])
    if (
        filt_fn == COMPLETE_SOURCE_TARBALL_NAME
        or filt_arch["kind"] != "filtered_derivative_source_tarball"
        or filt_arch["sha256"] != args.expected_filtered_source_tarball_sha256
        or filt_arch["bytes"] != args.expected_filtered_source_tarball_bytes
        or filt_arch["filtered_source_tree_sha256"] != args.expected_filtered_source_tree_sha256
        or isinstance(filt_arch["included_file_count"], bool) or filt_arch["included_file_count"] != FILTERED_SOURCE_FILE_COUNT
        or filt_arch["omitted_paths"] != ["SECURITY.md"]
        or filt_arch["legal_notices_preserved"] is not True
    ):
        raise SystemExit("FAIL[V5_FILTERED_SOURCE_ARCHIVE_MISMATCH]")

    # 3. Required non-claims (exact closed object, all 7 false)
    nc = assert_closed_dict(m["explicit_non_claims"], NON_CLAIM_KEYS, "explicit_non_claims")
    for k in NON_CLAIM_KEYS:
        if nc[k] is not False:
            raise SystemExit(f"FAIL[V5_NON_CLAIMS_VIOLATION]: {k}")

    # 4. Release archives, SBOMs, receipts, provenance
    rel_archives = m["release_archives"]
    if not isinstance(rel_archives, list) or len(rel_archives) != 2:
        raise SystemExit("FAIL[V5_RELEASE_ARCHIVES_COUNT]")
    arch_by_plat: Dict[str, dict] = {}
    for ra in rel_archives:
        if not isinstance(ra, dict):
            raise SystemExit("FAIL[V5_RELEASE_ARCHIVE_TYPE]")
        plat = ra.get("platform")
        if plat == "macos-arm64":
            assert_closed_dict(ra, MAC_ARCHIVE_KEYS, "release_archive[macos-arm64]")
            if ra["target_triple"] != "aarch64-apple-darwin":
                raise SystemExit("FAIL[V5_MAC_TRIPLE_MISMATCH]")
            if ra["local_baseline_comparison"] not in ALLOWED_MAC_BASELINE_STATUSES:
                raise SystemExit("FAIL[V5_MAC_LOCAL_STATUS_INVALID]")
            if ra["artifact_scope"] != MAC_SCOPE_CONST:
                raise SystemExit("FAIL[V5_MAC_ARTIFACT_SCOPE_MISMATCH]")
        elif plat == "linux-x86_64":
            assert_closed_dict(ra, LINUX_ARCHIVE_KEYS, "release_archive[linux-x86_64]")
            if ra["target_triple"] != "x86_64-unknown-linux-gnu":
                raise SystemExit("FAIL[V5_LINUX_TRIPLE_MISMATCH]")
            gv = str(ra["glibc_max_version"])
            if not GLIBC_STR_RE.match(gv) or parse_ver(gv) > parse_ver(args.max_glibc_version):
                raise SystemExit(f"FAIL[V5_GLIBC_CEILING]: {gv!r}")
            if ra["artifact_scope"] != LINUX_SCOPE_CONST:
                raise SystemExit("FAIL[V5_LINUX_ARTIFACT_SCOPE_MISMATCH]")
        else:
            raise SystemExit(f"FAIL[V5_INVALID_PLATFORM]: {plat!r}")
        if plat in arch_by_plat:
            raise SystemExit(f"FAIL[V5_DUP_PLATFORM]: {plat}")
        if ra["kind"] != "optional_prebuilt_archive" or ra["reproducibility_verdict"] != "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER":
            raise SystemExit(f"FAIL[V5_ARCHIVE_KIND_OR_VERDICT]: {plat}")
        if not HEX64_RE.match(str(ra["binary_sha256"])) or not isinstance(ra["artifact_scope"], str) or not ra["artifact_scope"]:
            raise SystemExit(f"FAIL[V5_ARCHIVE_BINARY_OR_SCOPE]: {plat}")
        arch_by_plat[plat] = ra
    if set(arch_by_plat.keys()) != REQUIRED_PLATFORMS:
        raise SystemExit("FAIL[V5_MISSING_TARGET_PLATFORM]")

    sboms = m["sboms"]
    if not isinstance(sboms, list) or len(sboms) != 3:
        raise SystemExit("FAIL[V6_SBOM_COUNT]")
    sbom_by_scope: Dict[str, dict] = {}
    for s in sboms:
        assert_closed_dict(s, SBOM_KEYS, "sbom")
        if s["format"] != "CycloneDX-1.5-JSON" or s["scope"] not in REQUIRED_SBOM_SCOPES or s["scope"] in sbom_by_scope:
            raise SystemExit(f"FAIL[V6_SBOM_SCOPE_OR_FORMAT]: {s!r}")
        sbom_by_scope[s["scope"]] = s

    receipts = m["receipts"]
    if not isinstance(receipts, list) or len(receipts) != 4:
        raise SystemExit("FAIL[V6_RECEIPT_COUNT]")
    receipt_by_key: Dict[Tuple[str, str], dict] = {}
    expected_pairs = {("env_receipt", "macos-arm64"), ("repro_report", "macos-arm64"), ("env_receipt", "linux-x86_64"), ("repro_report", "linux-x86_64")}
    for r in receipts:
        assert_closed_dict(r, RECEIPT_KEYS, "receipt")
        rk = (r["kind"], r["platform"])
        if rk not in expected_pairs or rk in receipt_by_key:
            raise SystemExit(f"FAIL[V6_RECEIPTS_MISMATCH]: {rk!r}")
        receipt_by_key[rk] = r

    prov = m["provenance"]
    if not isinstance(prov, list) or len(prov) != 1:
        raise SystemExit("FAIL[V6_PROVENANCE_COUNT]")
    prov_entry = assert_closed_dict(prov[0], PROV_ENTRY_KEYS, "provenance[0]")
    if prov_entry["format"] != "taintlock-unsigned-validation-record/v1" or prov_entry["signed_status"] != "unsigned_validation_only_not_signed":
        raise SystemExit("FAIL[V6_PROVENANCE_STATUS_MISMATCH]")

    # 5. Reconcile exact inventory & positive SHA-256 of ALL 10 referenced uploaded artifacts
    expected_entries = [filt_arch] + rel_archives + sboms + receipts
    expected_names: Dict[str, Tuple[int, str]] = {}
    for e in expected_entries:
        fn = assert_safe_basename(e["filename"])
        if fn == COMPLETE_SOURCE_TARBALL_NAME:
            raise SystemExit(f"FAIL[V4_FORBIDDEN_COMPLETE_SOURCE_UPLOAD]: {fn}")
        b_len = assert_pos_int(e["bytes"], f"{fn}.bytes")
        sha = str(e["sha256"])
        if not HEX64_RE.match(sha):
            raise SystemExit(f"FAIL[V1_INVALID_SHA256]: {fn}")
        if sha == args.expected_complete_source_tarball_sha256:
            raise SystemExit(f"FAIL[V4_FORBIDDEN_COMPLETE_SOURCE_UPLOAD]: {fn}")
        if fn in expected_names:
            raise SystemExit(f"FAIL[V4_DUPLICATE_FILENAME]: {fn}")
        expected_names[fn] = (b_len, sha)

    actual_names = set()
    for p_item in artifacts_dir.iterdir():
        if p_item.is_symlink() or not p_item.is_file():
            raise SystemExit(f"FAIL[V4_NON_REGULAR_FILE]: {p_item.name}")
        if is_forbidden_security_md_path(p_item.name) or p_item.name == COMPLETE_SOURCE_TARBALL_NAME:
            raise SystemExit(f"FAIL[V4_FORBIDDEN_ARTIFACT_FILE]: {p_item.name}")
        actual_names.add(p_item.name)
    if actual_names != set(expected_names.keys()):
        raise SystemExit(f"FAIL[V4_INVENTORY_MISMATCH]: extra={sorted(actual_names - set(expected_names))} missing={sorted(set(expected_names) - actual_names)}")

    loaded_bytes: Dict[str, bytes] = {}
    for fn, (exp_b, exp_s) in sorted(expected_names.items()):
        data = (artifacts_dir / fn).read_bytes()
        if len(data) != exp_b:
            raise SystemExit(f"FAIL[V1_SIZE_MISMATCH]: {fn}")
        if hashlib.sha256(data).hexdigest() != exp_s:
            raise SystemExit(f"FAIL[V1_SHA256_MISMATCH]: {fn}")
        loaded_bytes[fn] = data

    # 6. Downloaded-bundle parity verification of filtered source archive, receipts, SBOMs, and prebuilt archives
    validate_filtered_source_tar(
        artifacts_dir / filt_fn,
        args.expected_filtered_source_tree_sha256,
        args.expected_cargo_lock_sha256,
    )

    mac_env_fn = receipt_by_key[("env_receipt", "macos-arm64")]["filename"]
    mac_rep_fn = receipt_by_key[("repro_report", "macos-arm64")]["filename"]
    lin_env_fn = receipt_by_key[("env_receipt", "linux-x86_64")]["filename"]
    lin_rep_fn = receipt_by_key[("repro_report", "linux-x86_64")]["filename"]
    mac_env_b = loaded_bytes[mac_env_fn]
    mac_rep_b = loaded_bytes[mac_rep_fn]
    lin_env_b = loaded_bytes[lin_env_fn]
    lin_rep_b = loaded_bytes[lin_rep_fn]

    for fn, raw_b in ((mac_env_fn, mac_env_b), (mac_rep_fn, mac_rep_b), (lin_env_fn, lin_env_b), (lin_rep_fn, lin_rep_b)):
        check_public_hygiene(fn, raw_b.decode("utf-8"), allow_purl=False)
    for scope_key in ("lockfile_full_graph", "macos_arm64_target_filtered", "linux_x86_64_target_filtered"):
        s_fn = sbom_by_scope[scope_key]["filename"]
        check_public_hygiene(s_fn, loaded_bytes[s_fn].decode("utf-8"), allow_purl=True)

    validate_env_receipt("macos-arm64", json.loads(mac_env_b.decode("utf-8")))
    validate_env_receipt("linux-x86_64", json.loads(lin_env_b.decode("utf-8")))
    validate_repro_report(
        "macos-arm64", json.loads(mac_rep_b.decode("utf-8")),
        arch_by_plat["macos-arm64"]["binary_sha256"],
        arch_by_plat["macos-arm64"]["local_baseline_comparison"], "", args.max_glibc_version,
    )
    validate_repro_report(
        "linux-x86_64", json.loads(lin_rep_b.decode("utf-8")),
        arch_by_plat["linux-x86_64"]["binary_sha256"],
        "", arch_by_plat["linux-x86_64"]["glibc_max_version"], args.max_glibc_version,
    )

    validate_sbom(
        json.loads(loaded_bytes[sbom_by_scope["lockfile_full_graph"]["filename"]].decode("utf-8")),
        "lockfile_full_graph", args.expected_product_commit, args.expected_product_tree,
        args.expected_complete_source_tarball_sha256, filt_fn, args.expected_filtered_source_tarball_sha256,
        args.expected_cargo_lock_sha256,
    )
    validate_sbom(
        json.loads(loaded_bytes[sbom_by_scope["macos_arm64_target_filtered"]["filename"]].decode("utf-8")),
        "macos_arm64_target_filtered", args.expected_product_commit, args.expected_product_tree,
        args.expected_complete_source_tarball_sha256, filt_fn, args.expected_filtered_source_tarball_sha256,
        args.expected_cargo_lock_sha256,
        triple="aarch64-apple-darwin", bin_sha=arch_by_plat["macos-arm64"]["binary_sha256"],
    )
    validate_sbom(
        json.loads(loaded_bytes[sbom_by_scope["linux_x86_64_target_filtered"]["filename"]].decode("utf-8")),
        "linux_x86_64_target_filtered", args.expected_product_commit, args.expected_product_tree,
        args.expected_complete_source_tarball_sha256, filt_fn, args.expected_filtered_source_tarball_sha256,
        args.expected_cargo_lock_sha256,
        triple="x86_64-unknown-linux-gnu", bin_sha=arch_by_plat["linux-x86_64"]["binary_sha256"],
    )

    validate_prebuilt_tar(
        artifacts_dir / arch_by_plat["macos-arm64"]["filename"], "macos-arm64",
        arch_by_plat["macos-arm64"]["binary_sha256"], mac_env_b, mac_rep_b,
    )
    validate_prebuilt_tar(
        artifacts_dir / arch_by_plat["linux-x86_64"]["filename"], "linux-x86_64",
        arch_by_plat["linux-x86_64"]["binary_sha256"], lin_env_b, lin_rep_b,
        linux_glibc=arch_by_plat["linux-x86_64"]["glibc_max_version"],
    )

    # 7. Verify unsigned provenance file AND reconcile closed keys, builder, source, flags & exact 10 subjects
    prov_fn = assert_safe_basename(prov_entry["filename"])
    prov_file = prov_dir / prov_fn
    if not prov_file.is_file() or prov_file.is_symlink():
        raise SystemExit("FAIL[V6_MISSING_PROVENANCE_FILE]")
    prov_data = prov_file.read_bytes()
    if len(prov_data) != assert_pos_int(prov_entry["bytes"], "provenance.bytes") or hashlib.sha256(prov_data).hexdigest() != prov_entry["sha256"]:
        raise SystemExit("FAIL[V1_PROVENANCE_DIGEST_MISMATCH]")
    check_public_hygiene(prov_fn, prov_data.decode("utf-8"), allow_purl=False)
    prov_json = assert_closed_dict(json.loads(prov_data.decode("utf-8")), PROV_DOC_KEYS, "provenance_doc")
    if (
        prov_json["record_type"] != "taintlock-unsigned-validation-record/v1"
        or prov_json["signed"] is not False
        or prov_json["slsa_certified"] is not False
        or prov_json["timestamps_omitted_for_determinism"] is not True
    ):
        raise SystemExit("FAIL[V5_PROVENANCE_HEADER_OR_CLAIM_MISMATCH]")
    builder = assert_closed_dict(prov_json["builder"], PROV_BUILDER_KEYS, "provenance_doc.builder")
    expected_builder_id = f"https://github.com/karank2512/taintlock/{args.expected_control_workflow_path}"
    if (
        builder["id"] != expected_builder_id
        or builder["control_workflow_ref"] != args.expected_control_workflow_ref
        or builder["control_workflow_git_sha"] != args.expected_control_workflow_sha
    ):
        raise SystemExit("FAIL[V5_PROVENANCE_BUILDER_MISMATCH]")
    psrc = assert_closed_dict(prov_json["product_source"], PROV_SOURCE_KEYS, "provenance_doc.product_source")
    if (
        psrc["repository"] != "https://github.com/karank2512/taintlock"
        or psrc["product_git_commit"] != args.expected_product_commit
        or psrc["product_git_tree_oid"] != args.expected_product_tree
        or psrc["complete_source_tree_sha256"] != args.expected_complete_source_tree_sha256
        or psrc["complete_source_tarball_sha256"] != args.expected_complete_source_tarball_sha256
        or isinstance(psrc["complete_source_tarball_bytes"], bool) or psrc["complete_source_tarball_bytes"] != args.expected_complete_source_tarball_bytes
        or isinstance(psrc["complete_source_file_count"], bool) or psrc["complete_source_file_count"] != COMPLETE_SOURCE_FILE_COUNT
        or psrc["complete_source_uploaded"] is not False
        or psrc["omitted_from_downloadable_artifacts"] != ["SECURITY.md"]
        or psrc["source_date_epoch"] != args.expected_source_date_epoch
        or psrc["cargo_lock_sha256"] != args.expected_cargo_lock_sha256
    ):
        raise SystemExit("FAIL[V5_PROVENANCE_SOURCE_MISMATCH]")
    subjects = prov_json.get("subjects")
    if not isinstance(subjects, list) or len(subjects) != len(expected_names):
        raise SystemExit("FAIL[V6_PROVENANCE_SUBJECT_COUNT]")
    subj_map = {}
    for s in subjects:
        if not isinstance(s, dict) or set(s.keys()) != {"name", "bytes", "sha256"}:
            raise SystemExit("FAIL[V6_PROVENANCE_SUBJECT_SHAPE]")
        if is_forbidden_security_md_path(str(s["name"])) or s["name"] == COMPLETE_SOURCE_TARBALL_NAME or s["sha256"] == args.expected_complete_source_tarball_sha256:
            raise SystemExit("FAIL[V6_PROVENANCE_FORBIDDEN_SUBJECT]")
        subj_map[s["name"]] = (s["bytes"], s["sha256"])
    if subj_map != expected_names:
        raise SystemExit("FAIL[V6_PROVENANCE_SUBJECTS_MISMATCH]")

    print(f"UNSIGNED_VALIDATION_MANIFEST_VERIFIED_ONLY (NOT SIGNED) checked_artifacts={len(expected_names)} provenance=1")


if __name__ == "__main__":
    main()
