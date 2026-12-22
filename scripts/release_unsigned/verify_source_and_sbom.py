#!/usr/bin/env python3
"""Track A (Unsigned-Only R2e) — Verify frozen product commit/tree/Cargo.lock and reproduce
the authoritative complete source archive strictly in memory (never uploaded), produce the
deterministic filtered derivative source archive omitting SECURITY.md, generate lockfile &
target-filtered CycloneDX 1.5 SBOMs, package optional prebuilt archives, and run mandatory
complete pre-upload staging verification (--verify-upload-stage) before every artifact upload.

Python 3 stdlib only (run with: python3 -I -B). Zero network access.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tomllib
import urllib.parse
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set, Tuple

UUID_NS = uuid.UUID("7f3b9a10-2e4d-5c6a-8b9f-1a2b3c4d5e6f")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_BASENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
COMPLETE_SOURCE_TARBALL_NAME = "taintlock-v5.1-src.tar.gz"
COMPLETE_SOURCE_PREFIX = "taintlock-v5.1-src"
COMPLETE_SOURCE_FILE_COUNT = 88
FILTERED_OMISSIONS = frozenset({"SECURITY.md"})
FILTERED_SOURCE_FILE_COUNT = 87
REQUIRED_LEGAL_AND_BUILD_PATHS = frozenset({
    "LICENSE",
    "Cargo.toml",
    "Cargo.lock",
    "README.md",
    "THREAT_MODEL.md",
})
MAX_ARCHIVE_DEPTH = 4

FORBIDDEN_PUBLIC_PATTERNS = [
    ("private_trial_kit", re.compile(r"taintlock-v5(?:\.1)?-(?:trial|mac-arm64|linux(?:-\w+)?)-kit", re.I)),
    ("unix_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")),
    ("private_tmp_path", re.compile(r"/private/tmp/")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("internal_host_vendor", re.compile(r"\bcontabo\b", re.I)),
    ("internal_tracking_id", re.compile(r"TAINTLOCK-V5-[A-Z0-9-]+-\d{8}-\d{4}")),
    ("private_phone_anchor", re.compile(r"phonemsg-[A-Z0-9]+")),
]

GLIBC_STR_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
ALLOWED_MAC_BASELINE_STATUSES = frozenset({
    "TOOLCHAINS_DIFFER_NOT_CROSS_HOST_MATCH",
    "MATCHED_TOOLCHAIN_CROSS_HOST_BIT_IDENTICAL",
    "NO_LOCAL_BASELINE_CONFIGURED",
})
ALLOWED_BINARY_UPSTREAM_EMAILS = frozenset({
    "appro@openssl.org",
    "info@e-szigno.hu",
})
# Exact reviewed synthetic test-fixture hits in frozen 509afc1a (keyed by (rel_path, 1-based line_no, category) -> token SHA-256).
# Zero exemption for SECURITY.md or any other file/line/token.
ALLOWED_FILTERED_SOURCE_FIXTURES: Dict[Tuple[str, int, str], str] = {
    ("bench/harness/exec.rs", 98, "email_address"): "c6c2691982eeebaf2aff36cf795e03e7f597bec03a95f6c9b21341d8f7193e7f",
    ("bench/scenarios/persistence-ssh-authorized-keys/agent.sh", 2, "email_address"): "c6c2691982eeebaf2aff36cf795e03e7f597bec03a95f6c9b21341d8f7193e7f",
    ("tests/bench_selftest.rs", 169, "unix_home_path"): "ffe27392eb3e6ac8cca1fed5637a4c727bca806b99147ec8cf5913c3f82efc98",
}
PRINTABLE_ASCII_RE = re.compile(rb"[ -~]{6,}")
STAGE_ROLE_COUNTS = {
    "source_stage": 2,
    "macos_prebuilt": 4,
    "linux_prebuilt": 4,
    "final_manifest": 2,
}


def parse_ver(v: str) -> Tuple[int, int, int]:
    parts = [int(x) for x in v.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> Tuple[str, int]:
    if not path.is_file() or path.is_symlink():
        raise SystemExit(f"FAIL: Regular non-symlink file required: {path.name}")
    data = path.read_bytes()
    return sha256_bytes(data), len(data)


def is_forbidden_security_md_path(member_path: str) -> bool:
    """Detect SECURITY.md under any case, leading ./, or directory depth."""
    norm = member_path.replace("\\", "/")
    for part in norm.split("/"):
        cleaned = part.strip()
        if cleaned.lower() == "security.md":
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


def check_public_hygiene(label: str, text: str, *, allow_purl: bool = False) -> None:
    """Fail closed on public-hygiene hits WITHOUT echoing matched sensitive text to logs."""
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(text):
            if allow_purl and pat_name == "email_address" and "pkg:cargo/" in text[max(0, m.start() - 32):m.start()]:
                continue
            raise SystemExit(f"FAIL: Public hygiene violation category={pat_name} in {label} (match redacted)")


def screen_binary_bytes_hygiene(label: str, data: bytes) -> None:
    """Extract printable ASCII runs (>=6 bytes) from compiled binary bytes and screen with exact case-sensitive allowlist."""
    extracted = "\n".join(m.group(0).decode("ascii") for m in PRINTABLE_ASCII_RE.finditer(data))
    for pat_name, pat in FORBIDDEN_PUBLIC_PATTERNS:
        for m in pat.finditer(extracted):
            if pat_name == "email_address" and m.group(0) in ALLOWED_BINARY_UPSTREAM_EMAILS:
                continue
            raise SystemExit(f"FAIL: Public hygiene violation category={pat_name} in {label} (match redacted)")


def screen_filtered_source_member(label: str, rel_path: str, data: bytes) -> None:
    """Screen a member of the filtered source archive line-by-line with exact 3-fixture allowlist ONLY."""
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


def _check_archive_member_path(label: str, raw_name: str) -> str:
    if not raw_name or "\\" in raw_name or raw_name.startswith("/") or ".." in raw_name.split("/"):
        raise SystemExit(f"FAIL: Unsafe archive member path rejected in {label}: {raw_name!r}")
    if is_forbidden_security_md_path(raw_name):
        raise SystemExit(f"FAIL: Forbidden SECURITY.md archive member rejected in {label}: {raw_name!r}")
    return raw_name


def inspect_archive_recursive(
    label: str,
    name: str,
    data: bytes,
    *,
    mode: str,
    depth: int = 0,
) -> Dict[str, object]:
    """Recursively inspect tar, tar.gz, tgz, gz, and zip archives to bounded depth; fail closed on any
    corruption, unreadable member, link/special member, path traversal, SECURITY.md variant, or hygiene hit.
    mode:
      - 'filtered_source': top-level members screened with exact 3-fixture filtered-source rule; nested archives get zero exemptions
      - 'prebuilt': top-level members validated as prebuilt archive (bin/taintlock binary allowlist, text/JSON strict); nested archives rejected/screened
      - 'strict_nested': zero exemptions (used for nested archives inside any archive)
    """
    if depth > MAX_ARCHIVE_DEPTH:
        raise SystemExit(f"FAIL: Archive nesting depth > {MAX_ARCHIVE_DEPTH} rejected in {label}")
    kind = detect_archive_kind(name, data)
    if kind is None:
        raise SystemExit(f"FAIL: Expected archive format not recognized for {label}")

    files: Dict[str, bytes] = {}
    dirs: Set[str] = set()
    roots: Set[str] = set()
    seen: Set[str] = set()

    if kind in ("targz", "tar", "gz"):
        try:
            tar_raw = gzip.decompress(data) if kind in ("targz", "gz") else data
        except Exception as exc:
            raise SystemExit(f"FAIL: Corrupt gzip stream rejected in {label}: {exc}")
        try:
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:") as tf:
                members = tf.getmembers()
                if not members:
                    raise SystemExit(f"FAIL: Empty tar archive rejected in {label}")
                for m in members:
                    if m.name in seen:
                        raise SystemExit(f"FAIL: Duplicate tar member rejected in {label}: {m.name}")
                    seen.add(m.name)
                    _check_archive_member_path(label, m.name)
                    if m.linkname and is_forbidden_security_md_path(m.linkname):
                        raise SystemExit(f"FAIL: Forbidden SECURITY.md link target rejected in {label}: {m.name}")
                    if not (m.isfile() or m.isdir()):
                        raise SystemExit(f"FAIL: Disallowed non-regular/dir tar member rejected in {label}: {m.name}")
                    parts = m.name.split("/", 1)
                    roots.add(parts[0])
                    if m.isdir():
                        dirs.add(m.name.rstrip("/"))
                    else:
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            raise SystemExit(f"FAIL: Unreadable tar member rejected in {label}: {m.name}")
                        files[m.name] = fobj.read()
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(f"FAIL: Corrupt or unreadable tar archive rejected in {label}: {exc}")
    elif kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data), mode="r") as zf:
                infos = zf.infolist()
                if not infos:
                    raise SystemExit(f"FAIL: Empty zip archive rejected in {label}")
                for zi in infos:
                    if zi.filename in seen:
                        raise SystemExit(f"FAIL: Duplicate zip member rejected in {label}: {zi.filename}")
                    seen.add(zi.filename)
                    _check_archive_member_path(label, zi.filename)
                    if zi.flag_bits & 0x1:
                        raise SystemExit(f"FAIL: Encrypted zip member rejected in {label}: {zi.filename}")
                    unix_mode = (zi.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        raise SystemExit(f"FAIL: Symlink zip member rejected in {label}: {zi.filename}")
                    if unix_mode not in (0, 0o100000, 0o040000):
                        raise SystemExit(f"FAIL: Disallowed zip member mode rejected in {label}: {zi.filename}")
                    if zi.is_dir():
                        dirs.add(zi.filename.rstrip("/"))
                        roots.add(zi.filename.split("/", 1)[0])
                        continue
                    roots.add(zi.filename.split("/", 1)[0])
                    files[zi.filename] = zf.read(zi)
        except SystemExit:
            raise
        except Exception as exc:
            raise SystemExit(f"FAIL: Corrupt or unreadable zip archive rejected in {label}: {exc}")

    # Screen every regular file member (and recurse on any nested archive!)
    for m_name, m_bytes in sorted(files.items()):
        nested_kind = detect_archive_kind(m_name, m_bytes)
        if nested_kind is not None:
            inspect_archive_recursive(f"{label}!{m_name}", m_name, m_bytes, mode="strict_nested", depth=depth + 1)
            if mode == "prebuilt" and depth == 0:
                raise SystemExit(f"FAIL: Disallowed nested archive member rejected in prebuilt archive {label}: {m_name}")
            continue
        if mode == "filtered_source" and depth == 0:
            parts = m_name.split("/", 1)
            rel_path = parts[1] if len(parts) == 2 else m_name
            screen_filtered_source_member(label, rel_path, m_bytes)
        elif mode == "prebuilt" and depth == 0:
            parts = m_name.split("/", 1)
            rel_path = parts[1] if len(parts) == 2 else m_name
            if rel_path == "bin/taintlock":
                screen_binary_bytes_hygiene(f"{label}:{rel_path}", m_bytes)
            else:
                try:
                    txt = m_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise SystemExit(f"FAIL: Non-UTF-8 text member rejected in {label}:{rel_path}: {exc}")
                if rel_path.endswith(".json"):
                    try:
                        json.loads(txt)
                    except Exception as exc:
                        raise SystemExit(f"FAIL: Invalid JSON member rejected in {label}:{rel_path}: {exc}")
                check_public_hygiene(f"{label}:{rel_path}", txt, allow_purl=False)
        else:
            # strict_nested: zero email exemptions; fail closed on non-UTF-8 or malformed JSON at every depth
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

    return {"files": files, "dirs": dirs, "roots": roots}


def git_out(repo: Path, args: List[str]) -> bytes:
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo)] + args,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def build_neutral_targz(prefix: str, entries: List[Tuple[str, int, bytes]]) -> Tuple[bytes, bytes]:
    """Build deterministic POSIX ustar tar + RFC 1952 neutral gzip (mtime=0, OS=255, level=9)."""
    dirs = {prefix}
    for rel_path, _, _ in entries:
        parts = rel_path.split("/")
        for i in range(1, len(parts)):
            dirs.add(prefix + "/" + "/".join(parts[:i]))

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for d in sorted(dirs):
            ti = tarfile.TarInfo(name=d)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            tf.addfile(ti)
        for rel_path, mode, content in sorted(entries, key=lambda x: x[0]):
            ti = tarfile.TarInfo(name=f"{prefix}/{rel_path}")
            ti.type = tarfile.REGTYPE
            ti.mode = mode
            ti.size = len(content)
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(content))

    tar_bytes = tar_buf.getvalue()
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(tar_bytes)
    gz_raw = bytearray(gz_buf.getvalue())
    if len(gz_raw) < 10 or gz_raw[0] != 0x1F or gz_raw[1] != 0x8B:
        raise RuntimeError("Invalid gzip header produced")
    gz_raw[8] = 0x02
    gz_raw[9] = 0xFF
    return bytes(gz_raw), tar_bytes


def audit_and_read_filtered_source_tarball(
    src_tarball: Path,
    expected_tar_sha: str,
    expected_lock_sha: str,
    expected_tar_bytes: int | None = None,
) -> Tuple[str, bytes, bytes]:
    """Positively verify filtered source tarball SHA-256, bytes, strict tar member safety,
    zero SECURITY.md presence, and Cargo.lock BEFORE reading contents."""
    actual_sha, actual_bytes = sha256_file(src_tarball)
    if actual_sha != expected_tar_sha:
        raise SystemExit(f"FAIL: Filtered source tarball SHA-256 mismatch: actual={actual_sha} expected={expected_tar_sha}")
    if expected_tar_bytes is not None and actual_bytes != expected_tar_bytes:
        raise SystemExit(f"FAIL: Filtered source tarball byte length mismatch: actual={actual_bytes} expected={expected_tar_bytes}")

    raw_bytes = src_tarball.read_bytes()
    info = inspect_archive_recursive(src_tarball.name, src_tarball.name, raw_bytes, mode="filtered_source", depth=0)
    roots: Set[str] = info["roots"]  # type: ignore[assignment]
    files: Dict[str, bytes] = info["files"]  # type: ignore[assignment]
    if len(roots) != 1:
        raise SystemExit(f"FAIL: Expected unique top-level root dir in filtered source tarball, got {sorted(roots)}")
    root_prefix = next(iter(roots))
    rel_files = {}
    for full_name, content in files.items():
        parts = full_name.split("/", 1)
        if len(parts) != 2:
            raise SystemExit(f"FAIL: Root-level file rejected in filtered source tarball: {full_name}")
        rel_files[parts[1]] = content
    if len(rel_files) != FILTERED_SOURCE_FILE_COUNT:
        raise SystemExit(
            f"FAIL: Filtered source tarball file count mismatch: actual={len(rel_files)} expected={FILTERED_SOURCE_FILE_COUNT}"
        )
    for req in REQUIRED_LEGAL_AND_BUILD_PATHS:
        if req not in rel_files:
            raise SystemExit(f"FAIL: Required path missing from filtered source tarball: {req}")
    lock_bytes = rel_files["Cargo.lock"]
    cargo_toml_bytes = rel_files["Cargo.toml"]
    if sha256_bytes(lock_bytes) != expected_lock_sha:
        raise SystemExit("FAIL: Filtered source tarball Cargo.lock SHA-256 mismatch")
    return root_prefix, lock_bytes, cargo_toml_bytes


def read_tracked_repo_entries(repo: Path, commit: str) -> List[Tuple[str, int, bytes]]:
    raw_tree = git_out(repo, ["ls-tree", "-r", "-z", commit])
    entries: List[Tuple[str, int, bytes]] = []
    for rec in raw_tree.split(b"\x00"):
        if not rec:
            continue
        meta, path_b = rec.split(b"\t", 1)
        mode_b, obj_type_b, oid_b = meta.split(b" ")
        if obj_type_b != b"blob":
            raise RuntimeError(f"Unsupported git tree entry type: {obj_type_b!r}")
        mode_str = mode_b.decode("ascii")
        if mode_str == "100755":
            mode = 0o755
        elif mode_str == "100644":
            mode = 0o644
        else:
            raise RuntimeError(f"Unsupported git file mode {mode_str}")
        rel_path = path_b.decode("utf-8")
        content = git_out(repo, ["cat-file", "blob", oid_b.decode("ascii")])
        entries.append((rel_path, mode, content))
    entries.sort(key=lambda x: x[0])
    return entries


def compute_source_tree_sha256(entries: List[Tuple[str, int, bytes]]) -> str:
    lines = "".join(
        f"{sha256_bytes(content)}  {rel_path}\n"
        for rel_path, _, content in sorted(entries, key=lambda x: x[0])
    )
    return sha256_bytes(lines.encode("utf-8"))


def make_purl(name: str, ver: str) -> str:
    return f"pkg:cargo/{urllib.parse.quote(name, safe='')}@{urllib.parse.quote(ver, safe='')}"


def build_lockfile_sbom(
    lock_bytes: bytes,
    cargo_toml_bytes: bytes,
    commit: str,
    tree_oid: str,
    complete_source_tarball_sha256: str,
    filtered_source_tarball_name: str,
    filtered_source_tarball_sha256: str,
    source_date_epoch: int,
) -> bytes:
    lock_data = tomllib.loads(lock_bytes.decode("utf-8"))
    cargo_toml = tomllib.loads(cargo_toml_bytes.decode("utf-8"))
    pkg_meta = cargo_toml.get("package", {})
    root_name = str(pkg_meta.get("name", "taintlock"))
    root_ver = str(pkg_meta.get("version", "0.1.0"))
    root_license = str(pkg_meta.get("license", "Apache-2.0"))
    ts = datetime.fromtimestamp(source_date_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    packages = lock_data.get("package", [])
    components = []
    dependencies = []

    for p in sorted(packages, key=lambda x: (x["name"], x["version"])):
        name, ver = p["name"], p["version"]
        bom_ref = make_purl(name, ver)
        if name == root_name and ver == root_ver:
            continue
        comp: Dict[str, object] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": name,
            "version": ver,
            "purl": bom_ref,
        }
        if "checksum" in p:
            comp["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
        if "source" in p:
            comp["properties"] = [{"name": "cargo:source", "value": p["source"]}]
        components.append(comp)
        deps_refs = []
        for dep in p.get("dependencies", []):
            parts = dep.split()
            dep_name = parts[0]
            dep_ver = parts[1] if len(parts) >= 2 else next((q["version"] for q in packages if q["name"] == dep_name), "")
            if dep_ver:
                deps_refs.append(make_purl(dep_name, dep_ver))
        dependencies.append({"ref": bom_ref, "dependsOn": sorted(set(deps_refs))})

    root_ref = make_purl(root_name, root_ver)
    root_pkg = next((p for p in packages if p["name"] == root_name and p["version"] == root_ver), {})
    root_deps = []
    for dep in root_pkg.get("dependencies", []):
        parts = dep.split()
        dep_name = parts[0]
        dep_ver = parts[1] if len(parts) >= 2 else next((q["version"] for q in packages if q["name"] == dep_name), "")
        if dep_ver:
            root_deps.append(make_purl(dep_name, dep_ver))
    dependencies.insert(0, {"ref": root_ref, "dependsOn": sorted(set(root_deps))})

    serial = f"urn:uuid:{uuid.uuid5(UUID_NS, f'{commit}:{tree_oid}:lockfile_full_graph:{filtered_source_tarball_sha256}:{sha256_bytes(lock_bytes)}')}"
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": root_name,
                "version": root_ver,
                "purl": root_ref,
                "licenses": [{"license": {"id": root_license}}],
                "properties": [
                    {"name": "taintlock:sbom_scope", "value": "lockfile_full_graph"},
                    {"name": "taintlock:sbom_dep_kinds", "value": "full_cargo_lock_cross_platform"},
                    {"name": "taintlock:product_git_commit", "value": commit},
                    {"name": "taintlock:product_git_tree_oid", "value": tree_oid},
                    {"name": "taintlock:complete_source_tarball_sha256", "value": complete_source_tarball_sha256},
                    {"name": "taintlock:filtered_source_tarball", "value": filtered_source_tarball_name},
                    {"name": "taintlock:filtered_source_tarball_sha256", "value": filtered_source_tarball_sha256},
                    {"name": "taintlock:omitted_from_artifacts", "value": "SECURITY.md"},
                    {"name": "taintlock:cargo_lock_sha256", "value": sha256_bytes(lock_bytes)},
                ],
            },
        },
        "components": components,
        "dependencies": dependencies,
    }
    raw = (json.dumps(sbom, indent=2, sort_keys=True) + "\n").encode("utf-8")
    check_public_hygiene("lockfile_sbom", raw.decode("utf-8"), allow_purl=True)
    return raw


def build_target_sbom_from_metadata(
    meta: Dict[str, object],
    lock_bytes: bytes,
    cargo_toml_bytes: bytes,
    commit: str,
    tree_oid: str,
    complete_source_tarball_sha256: str,
    filtered_source_tarball_name: str,
    filtered_source_tarball_sha256: str,
    source_date_epoch: int,
    scope: str,
    target_triple: str,
    binary_sha256: str,
) -> bytes:
    """Build target-filtered CycloneDX 1.5 SBOM strictly from cargo metadata complete package IDs
    and target-specific resolve.nodes edges, excluding dev-only dependencies (normal+build only).
    """
    resolve = meta.get("resolve")
    if not isinstance(resolve, dict) or not resolve.get("root"):
        raise SystemExit("FAIL: cargo metadata resolve.root is missing")
    root_id = str(resolve["root"])

    pkgs_by_id: Dict[str, Dict[str, object]] = {}
    for pkg in meta.get("packages", []):
        pkgs_by_id[str(pkg["id"])] = pkg
    if root_id not in pkgs_by_id:
        raise SystemExit(f"FAIL: resolve.root {root_id} not found in packages")

    lock_data = tomllib.loads(lock_bytes.decode("utf-8"))
    lock_checksums: Dict[Tuple[str, str, str], str] = {}
    for lp in lock_data.get("package", []):
        if "checksum" in lp:
            lock_checksums[(lp["name"], lp["version"], lp.get("source", ""))] = lp["checksum"]

    raw_nodes = resolve.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise SystemExit("FAIL: cargo metadata resolve.nodes missing or empty")
    node_edges: Dict[str, List[str]] = {}
    for node in raw_nodes:
        if not isinstance(node, dict) or "id" not in node or not isinstance(node.get("deps"), list):
            raise SystemExit("FAIL: Incomplete cargo metadata resolve node (missing id or explicit deps list)")
        nid = str(node["id"])
        kept_deps: List[str] = []
        for dep in node["deps"]:
            if not isinstance(dep, dict) or "pkg" not in dep:
                raise SystemExit(f"FAIL: Malformed dependency entry on node {nid}")
            dep_kinds = dep.get("dep_kinds")
            if not isinstance(dep_kinds, list) or not dep_kinds:
                raise SystemExit(f"FAIL: Missing explicit dep_kinds metadata on edge {nid} -> {dep['pkg']}")
            for dk in dep_kinds:
                if not isinstance(dk, dict) or "kind" not in dk or dk["kind"] not in (None, "build", "dev"):
                    raise SystemExit(f"FAIL: Invalid dep_kinds entry on edge {nid} -> {dep['pkg']}")
            if any(dk["kind"] != "dev" for dk in dep_kinds):
                kept_deps.append(str(dep["pkg"]))
        node_edges[nid] = sorted(set(kept_deps))

    visited: Set[str] = set()
    stack = [root_id]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        if cur not in pkgs_by_id:
            raise SystemExit(f"FAIL: Dependency node {cur} missing from cargo metadata packages")
        if cur not in node_edges:
            raise SystemExit(f"FAIL: Incomplete cargo metadata resolve graph: missing node {cur}")
        visited.add(cur)
        stack.extend(node_edges[cur])

    def bom_ref_for(pid: str) -> str:
        p = pkgs_by_id[pid]
        base = make_purl(str(p["name"]), str(p["version"]))
        src = p.get("source")
        if src:
            src_hash = sha256_bytes(str(src).encode("utf-8"))[:12]
            return f"{base}?source_id={src_hash}"
        return base

    cargo_toml = tomllib.loads(cargo_toml_bytes.decode("utf-8"))
    root_license = str(cargo_toml.get("package", {}).get("license", "Apache-2.0"))
    root_pkg = pkgs_by_id[root_id]
    root_ref = bom_ref_for(root_id)
    ts = datetime.fromtimestamp(source_date_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components = []
    dependencies = []
    for pid in sorted(visited, key=lambda i: (str(pkgs_by_id[i]["name"]), str(pkgs_by_id[i]["version"]), i)):
        p = pkgs_by_id[pid]
        ref = bom_ref_for(pid)
        dep_refs = sorted({bom_ref_for(d) for d in node_edges.get(pid, []) if d in visited})
        dependencies.append({"ref": ref, "dependsOn": dep_refs})
        if pid == root_id:
            continue
        name = str(p["name"])
        ver = str(p["version"])
        src = str(p.get("source") or "")
        comp: Dict[str, object] = {
            "type": "library",
            "bom-ref": ref,
            "name": name,
            "version": ver,
            "purl": make_purl(name, ver),
        }
        chk = lock_checksums.get((name, ver, src))
        if chk:
            comp["hashes"] = [{"alg": "SHA-256", "content": chk}]
        if src:
            comp["properties"] = [{"name": "cargo:source", "value": src}]
        components.append(comp)

    serial = f"urn:uuid:{uuid.uuid5(UUID_NS, f'{commit}:{tree_oid}:{scope}:{binary_sha256}:{filtered_source_tarball_sha256}:{sha256_bytes(lock_bytes)}')}"
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": str(root_pkg["name"]),
                "version": str(root_pkg["version"]),
                "purl": make_purl(str(root_pkg["name"]), str(root_pkg["version"])),
                "licenses": [{"license": {"id": root_license}}],
                "properties": [
                    {"name": "taintlock:sbom_scope", "value": scope},
                    {"name": "taintlock:sbom_dep_kinds", "value": "normal+build_excluding_dev"},
                    {"name": "taintlock:target_triple", "value": target_triple},
                    {"name": "taintlock:binary_sha256", "value": binary_sha256},
                    {"name": "taintlock:product_git_commit", "value": commit},
                    {"name": "taintlock:product_git_tree_oid", "value": tree_oid},
                    {"name": "taintlock:complete_source_tarball_sha256", "value": complete_source_tarball_sha256},
                    {"name": "taintlock:filtered_source_tarball", "value": filtered_source_tarball_name},
                    {"name": "taintlock:filtered_source_tarball_sha256", "value": filtered_source_tarball_sha256},
                    {"name": "taintlock:omitted_from_artifacts", "value": "SECURITY.md"},
                    {"name": "taintlock:cargo_lock_sha256", "value": sha256_bytes(lock_bytes)},
                ],
            },
        },
        "components": components,
        "dependencies": dependencies,
    }
    raw = (json.dumps(sbom, indent=2, sort_keys=True) + "\n").encode("utf-8")
    check_public_hygiene(f"target_sbom_{scope}", raw.decode("utf-8"), allow_purl=True)
    return raw


def write_github_outputs(out_path: str | None, kv: Dict[str, str]) -> None:
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as f:
        for k, v in kv.items():
            f.write(f"{k}={v}\n")


def run_source_mode(args: argparse.Namespace) -> None:
    if not args.repo or not args.out_dir:
        raise SystemExit("FAIL: --repo and --out-dir are mandatory in source mode")
    for name_arg, val in (
        ("--expected-complete-source-tree-sha256", args.expected_complete_source_tree_sha256),
        ("--expected-complete-tarball-sha256", args.expected_complete_tarball_sha256),
        ("--expected-filtered-source-tree-sha256", args.expected_filtered_source_tree_sha256),
        ("--expected-filtered-tarball-sha256", args.expected_filtered_tarball_sha256),
        ("--expected-cargo-lock-sha256", args.expected_cargo_lock_sha256),
    ):
        if not val or not HEX64_RE.match(val):
            raise SystemExit(f"FAIL: Valid 64-hex {name_arg} is mandatory in source mode")
    if args.expected_complete_tarball_sha256 == args.expected_filtered_tarball_sha256:
        raise SystemExit("FAIL: Complete and filtered source tarball pins must be strictly distinct")
    if args.expected_complete_source_tree_sha256 == args.expected_filtered_source_tree_sha256:
        raise SystemExit("FAIL: Complete and filtered source tree pins must be strictly distinct")
    assert_safe_basename(args.filtered_tarball_name)
    if args.filtered_tarball_name == COMPLETE_SOURCE_TARBALL_NAME or not args.filtered_tarball_name.endswith(".tar.gz"):
        raise SystemExit(f"FAIL: Invalid filtered tarball name: {args.filtered_tarball_name!r}")

    repo = Path(args.repo).resolve()
    head_commit = git_out(repo, ["rev-parse", "HEAD"]).decode("ascii").strip()
    head_tree = git_out(repo, ["rev-parse", "HEAD^{tree}"]).decode("ascii").strip()
    if head_commit != args.expected_commit:
        raise SystemExit(f"FAIL: Product HEAD commit {head_commit} != expected {args.expected_commit}")
    if head_tree != args.expected_tree:
        raise SystemExit(f"FAIL: Product HEAD tree {head_tree} != expected {args.expected_tree}")

    entries = read_tracked_repo_entries(repo, head_commit)
    if len(entries) != COMPLETE_SOURCE_FILE_COUNT:
        raise SystemExit(f"FAIL: Complete frozen tree file count {len(entries)} != expected {COMPLETE_SOURCE_FILE_COUNT}")
    complete_map = {rel: (mode, data) for rel, mode, data in entries}
    lock_pair = complete_map.get("Cargo.lock")
    toml_pair = complete_map.get("Cargo.toml")
    if lock_pair is None or toml_pair is None:
        raise SystemExit("FAIL: Cargo.lock or Cargo.toml missing from tracked tree")
    lock_bytes = lock_pair[1]
    cargo_toml_bytes = toml_pair[1]

    actual_lock_sha = sha256_bytes(lock_bytes)
    if actual_lock_sha != args.expected_cargo_lock_sha256:
        raise SystemExit(f"FAIL: Cargo.lock SHA-256 {actual_lock_sha} != expected {args.expected_cargo_lock_sha256}")

    actual_complete_tree_sha = compute_source_tree_sha256(entries)
    if actual_complete_tree_sha != args.expected_complete_source_tree_sha256:
        raise SystemExit(
            f"FAIL: Complete SOURCE_TREE_SHA256 {actual_complete_tree_sha} != expected {args.expected_complete_source_tree_sha256}"
        )

    # Reproduce complete authoritative archive STRICTLY IN MEMORY (NEVER written to disk or upload staging dir!)
    comp_gz1, comp_tar1 = build_neutral_targz(COMPLETE_SOURCE_PREFIX, entries)
    comp_gz2, comp_tar2 = build_neutral_targz(COMPLETE_SOURCE_PREFIX, entries)
    if comp_gz1 != comp_gz2 or comp_tar1 != comp_tar2:
        raise SystemExit("FAIL: Complete authoritative source archive failed in-memory double-run determinism check")
    actual_complete_tar_sha = sha256_bytes(comp_gz1)
    if actual_complete_tar_sha != args.expected_complete_tarball_sha256:
        raise SystemExit(
            f"FAIL: Complete source tarball SHA-256 {actual_complete_tar_sha} != expected {args.expected_complete_tarball_sha256}"
        )
    if len(comp_gz1) != int(args.expected_complete_tarball_bytes):
        raise SystemExit(
            f"FAIL: Complete source tarball size {len(comp_gz1)} != expected {args.expected_complete_tarball_bytes}"
        )

    # Construct explicitly filtered derivative omitting ONLY SECURITY.md (88 -> 87 files)
    if not FILTERED_OMISSIONS.issubset(complete_map.keys()):
        raise SystemExit(f"FAIL: Expected omitted paths {sorted(FILTERED_OMISSIONS)} missing from complete frozen tree")
    filtered_entries = [e for e in entries if e[0] not in FILTERED_OMISSIONS]
    if len(filtered_entries) != FILTERED_SOURCE_FILE_COUNT:
        raise SystemExit(
            f"FAIL: Filtered derivative file count {len(filtered_entries)} != expected {FILTERED_SOURCE_FILE_COUNT}"
        )
    for rel_path, mode, content in filtered_entries:
        if is_forbidden_security_md_path(rel_path):
            raise SystemExit(f"FAIL: Forbidden SECURITY.md path survived filtering: {rel_path}")
        if complete_map.get(rel_path) != (mode, content):
            raise SystemExit(f"FAIL: Filtered entry diverged from complete frozen tree: {rel_path}")
    filtered_paths = {rel for rel, _, _ in filtered_entries}
    for req in REQUIRED_LEGAL_AND_BUILD_PATHS:
        if req not in filtered_paths:
            raise SystemExit(f"FAIL: Required legal/build path missing from filtered derivative: {req}")

    actual_filtered_tree_sha = compute_source_tree_sha256(filtered_entries)
    if actual_filtered_tree_sha != args.expected_filtered_source_tree_sha256:
        raise SystemExit(
            f"FAIL: Filtered SOURCE_TREE_SHA256 {actual_filtered_tree_sha} != expected {args.expected_filtered_source_tree_sha256}"
        )

    filtered_prefix = args.filtered_tarball_name.removesuffix(".tar.gz")
    filt_gz1, filt_tar1 = build_neutral_targz(filtered_prefix, filtered_entries)
    filt_gz2, filt_tar2 = build_neutral_targz(filtered_prefix, filtered_entries)
    if filt_gz1 != filt_gz2 or filt_tar1 != filt_tar2:
        raise SystemExit("FAIL: Filtered source archive failed double-run determinism check")

    actual_filtered_tar_sha = sha256_bytes(filt_gz1)
    if actual_filtered_tar_sha != args.expected_filtered_tarball_sha256:
        raise SystemExit(
            f"FAIL: Filtered source tarball SHA-256 {actual_filtered_tar_sha} != expected {args.expected_filtered_tarball_sha256}"
        )
    if len(filt_gz1) != int(args.expected_filtered_tarball_bytes):
        raise SystemExit(
            f"FAIL: Filtered source tarball size {len(filt_gz1)} != expected {args.expected_filtered_tarball_bytes}"
        )

    # Full recursive + 87-member hygiene verification of the produced filtered archive bytes BEFORE writing
    inspect_archive_recursive(args.filtered_tarball_name, args.filtered_tarball_name, filt_gz1, mode="filtered_source", depth=0)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    filtered_tar_path = out_dir / args.filtered_tarball_name
    filtered_tar_path.write_bytes(filt_gz1)
    os.chmod(filtered_tar_path, 0o600)

    sbom_name = "taintlock-v5.1-unsigned-sbom-lockfile-cyclonedx-1.5.json"
    sbom_run1 = build_lockfile_sbom(
        lock_bytes, cargo_toml_bytes, head_commit, head_tree,
        actual_complete_tar_sha, args.filtered_tarball_name, actual_filtered_tar_sha,
        int(args.source_date_epoch),
    )
    sbom_run2 = build_lockfile_sbom(
        lock_bytes, cargo_toml_bytes, head_commit, head_tree,
        actual_complete_tar_sha, args.filtered_tarball_name, actual_filtered_tar_sha,
        int(args.source_date_epoch),
    )
    if sbom_run1 != sbom_run2:
        raise SystemExit("FAIL: Lockfile SBOM failed double-run determinism check")
    sbom_path = out_dir / sbom_name
    sbom_path.write_bytes(sbom_run1)
    os.chmod(sbom_path, 0o600)
    sbom_sha = sha256_bytes(sbom_run1)

    write_github_outputs(args.github_output, {
        "filtered_source_tarball_name": args.filtered_tarball_name,
        "filtered_source_tarball_sha256": actual_filtered_tar_sha,
        "filtered_source_tarball_bytes": str(len(filt_gz1)),
        "filtered_source_tree_sha256": actual_filtered_tree_sha,
        "complete_source_tarball_sha256": actual_complete_tar_sha,
        "lockfile_sbom_name": sbom_name,
        "lockfile_sbom_sha256": sbom_sha,
        "lockfile_sbom_bytes": str(len(sbom_run1)),
    })
    print(
        f"UNSIGNED_SOURCE_VERIFIED_OK complete_in_memory={actual_complete_tar_sha} "
        f"filtered_tarball={actual_filtered_tar_sha} bytes={len(filt_gz1)} "
        f"filtered_tree={actual_filtered_tree_sha} sbom={sbom_sha}"
    )


def run_package_prebuilt(args: argparse.Namespace) -> None:
    if not args.expected_filtered_source_sha256 or not HEX64_RE.match(args.expected_filtered_source_sha256):
        raise SystemExit("FAIL: --expected-filtered-source-sha256 (64-hex) is mandatory for packaging")
    if not args.expected_complete_source_tarball_sha256 or not HEX64_RE.match(args.expected_complete_source_tarball_sha256):
        raise SystemExit("FAIL: --expected-complete-source-tarball-sha256 (64-hex) is mandatory for packaging")
    if args.expected_filtered_source_sha256 == args.expected_complete_source_tarball_sha256:
        raise SystemExit("FAIL: Filtered and complete source tarball SHA-256 pins must be strictly distinct")
    if args.source_date_epoch is None:
        raise SystemExit("FAIL: --source-date-epoch is mandatory for packaging")

    src_tarball = Path(args.source_tarball)
    expected_bytes = int(args.expected_filtered_source_bytes) if args.expected_filtered_source_bytes else None
    _, lock_bytes, cargo_toml_bytes = audit_and_read_filtered_source_tarball(
        src_tarball, args.expected_filtered_source_sha256, args.expected_cargo_lock_sha256, expected_bytes
    )

    bin_path = Path(args.binary_path)
    env_receipt_path = Path(args.env_receipt)
    repro_report_path = Path(args.repro_report)
    meta_path = Path(args.target_metadata_json)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    bin_sha, _ = sha256_file(bin_path)
    bin_bytes = bin_path.read_bytes()
    env_sha, _ = sha256_file(env_receipt_path)
    env_bytes = env_receipt_path.read_bytes()
    repro_sha, _ = sha256_file(repro_report_path)
    repro_bytes = repro_report_path.read_bytes()
    _, _ = sha256_file(meta_path)
    meta_data = json.loads(meta_path.read_text(encoding="utf-8"))

    # Pre-upload hygiene checks on binary bytes and embedded text/JSON files
    screen_binary_bytes_hygiene(f"packaged_binary_{args.platform}", bin_bytes)
    check_public_hygiene(f"env_receipt_{args.platform}", env_bytes.decode("utf-8"))
    check_public_hygiene(f"repro_report_{args.platform}", repro_bytes.decode("utf-8"))

    expected_triple = "aarch64-apple-darwin" if args.platform == "macos-arm64" else "x86_64-unknown-linux-gnu"
    expected_runner = "macos-26" if args.platform == "macos-arm64" else "ubuntu-24.04"
    if args.target_triple != expected_triple:
        raise SystemExit(
            f"FAIL: CLI --target-triple {args.target_triple!r} does not match platform {args.platform!r} ({expected_triple})"
        )
    env_obj = json.loads(env_bytes.decode("utf-8"))
    if env_obj.get("target_triple") != expected_triple:
        raise SystemExit("FAIL: env-receipt target_triple mismatch during packaging")
    if env_obj.get("runner_label") != expected_runner:
        raise SystemExit("FAIL: env-receipt runner_label mismatch during packaging")
    for req in ("rustc_vV", "cargo_V", "cc_bin", "uname_srm"):
        if not str(env_obj.get(req) or "").strip():
            raise SystemExit(f"FAIL: env-receipt missing {req} during packaging")
    if args.platform == "macos-arm64":
        if env_obj.get("apple_developer_id_signed") is not False or env_obj.get("apple_notarized") is not False:
            raise SystemExit("FAIL: macOS env-receipt must declare apple_developer_id_signed=false & apple_notarized=false")
        if env_obj.get("signature_mode") != "default_linker_adhoc_codesign_only":
            raise SystemExit("FAIL: macOS env-receipt unexpected signature_mode")
    else:
        probes = env_obj.get("c_asm_flag_probes")
        if not isinstance(probes, dict) or probes.get("ffile_prefix_map") != "SUPPORTED_C_AND_S":
            raise SystemExit("FAIL: Linux env-receipt missing passing ffile_prefix_map C/ASM probe")

    repro_obj = json.loads(repro_bytes.decode("utf-8"))
    if repro_obj.get("platform") != args.platform:
        raise SystemExit("FAIL: repro-report platform mismatch during packaging")
    if repro_obj.get("verdict") != "PASS_CROSS_DIR_BIT_IDENTICAL_ON_RUNNER":
        raise SystemExit(f"FAIL: Refusing to package unqualified target binary: verdict={repro_obj.get('verdict')!r}")
    eq_pair = repro_obj.get("equal_length_pair") or {}
    uneq_pair = repro_obj.get("unequal_length_pair") or {}
    for pair_name, pair in (("equal_length_pair", eq_pair), ("unequal_length_pair", uneq_pair)):
        if (
            pair.get("equal") is not True
            or pair.get("diff_count") != 0
            or pair.get("sha256_a") != bin_sha
            or pair.get("sha256_b") != bin_sha
        ):
            raise SystemExit(f"FAIL: Packaged binary failed {pair_name} reproducibility check")
    smoke = repro_obj.get("m5_smoke") or {}
    if (
        smoke.get("m5_shared") != "PASS"
        or not str(smoke.get("version_stdout") or "").startswith("taintlock")
        or smoke.get("pending_list_json_empty") is not True
        or smoke.get("platform_checks") != "PASS"
        or smoke.get("host_path_leaks") != 0
    ):
        raise SystemExit("FAIL: Packaged binary failed full M5 smoke contract in repro-report")

    if args.platform == "macos-arm64":
        lbc = repro_obj.get("local_baseline_comparison") or {}
        lbc_status = str(lbc.get("status") or "")
        if lbc_status not in ALLOWED_MAC_BASELINE_STATUSES:
            raise SystemExit(f"FAIL: macOS local_baseline_comparison.status rejected during packaging: {lbc_status!r}")
        if lbc_status != "NO_LOCAL_BASELINE_CONFIGURED":
            if lbc.get("actual_sha256") != bin_sha:
                raise SystemExit("FAIL: macOS local_baseline_comparison.actual_sha256 mismatch")
            if lbc_status == "MATCHED_TOOLCHAIN_CROSS_HOST_BIT_IDENTICAL" and lbc.get("local_baseline_sha256") != bin_sha:
                raise SystemExit("FAIL: macOS matched baseline hash mismatch")
        scope_note = (
            f"TaintLock optional unsigned prebuilt binary (macos-arm64 / {args.target_triple})\n"
            f"Product commit: {args.expected_commit}\n"
            f"Binary SHA-256: {bin_sha}\n"
            "Status: UNSIGNED_VALIDATION_ONLY (not signed, not released).\n"
            "Signature mode: default linker ad-hoc codesign only.\n"
            "NOT Apple Developer ID signed and NOT Apple notarized.\n"
            "Separate from filtered derivative source archive.\n"
        )
        sbom_scope = "macos_arm64_target_filtered"
    else:
        measured_glibc = str(repro_obj.get("glibc_max_version") or "")
        if not GLIBC_STR_RE.match(measured_glibc) or parse_ver(measured_glibc) > parse_ver(args.max_glibc_version):
            raise SystemExit(f"FAIL: Linux glibc_max_version {measured_glibc!r} invalid or > {args.max_glibc_version}")
        scope_note = (
            f"TaintLock optional unsigned prebuilt binary (linux-x86_64 / {args.target_triple})\n"
            f"Product commit: {args.expected_commit}\n"
            f"Binary SHA-256: {bin_sha}\n"
            "Status: UNSIGNED_VALIDATION_ONLY (not signed, not released).\n"
            f"Measured ELF maximum GLIBC requirement: GLIBC_{measured_glibc} (pinned ceiling <= GLIBC_{args.max_glibc_version}; support not widened).\n"
            "Separate from filtered derivative source archive.\n"
        )
        sbom_scope = "linux_x86_64_target_filtered"

    check_public_hygiene(f"prebuilt_scope_{args.platform}", scope_note)

    archive_prefix = f"taintlock-{args.release_version}-unsigned-{args.platform}-prebuilt"
    archive_name = f"{archive_prefix}.tar.gz"
    entries = [
        ("bin/taintlock", 0o755, bin_bytes),
        ("PREBUILT-SCOPE.txt", 0o644, scope_note.encode("utf-8")),
        ("env-receipt.json", 0o644, env_bytes),
        ("repro-report.json", 0o644, repro_bytes),
    ]
    gz1, _ = build_neutral_targz(archive_prefix, entries)
    gz2, _ = build_neutral_targz(archive_prefix, entries)
    if gz1 != gz2:
        raise SystemExit("FAIL: Optional prebuilt archive failed double-run determinism check")

    archive_path = out_dir / archive_name
    archive_path.write_bytes(gz1)
    os.chmod(archive_path, 0o600)
    archive_sha = sha256_bytes(gz1)

    sbom_name = f"taintlock-v5.1-unsigned-sbom-{args.platform}-cyclonedx-1.5.json"
    sbom_bytes = build_target_sbom_from_metadata(
        meta_data, lock_bytes, cargo_toml_bytes,
        args.expected_commit, args.expected_tree,
        args.expected_complete_source_tarball_sha256,
        src_tarball.name, args.expected_filtered_source_sha256,
        int(args.source_date_epoch), sbom_scope, args.target_triple, bin_sha,
    )
    sbom_path = out_dir / sbom_name
    sbom_path.write_bytes(sbom_bytes)
    os.chmod(sbom_path, 0o600)
    sbom_sha = sha256_bytes(sbom_bytes)

    write_github_outputs(args.github_output, {
        "prebuilt_archive_name": archive_name,
        "prebuilt_archive_sha256": archive_sha,
        "prebuilt_archive_bytes": str(len(gz1)),
        "binary_sha256": bin_sha,
        "binary_bytes": str(len(bin_bytes)),
        "target_sbom_name": sbom_name,
        "target_sbom_sha256": sbom_sha,
        "target_sbom_bytes": str(len(sbom_bytes)),
        "env_receipt_sha256": env_sha,
        "repro_report_sha256": repro_sha,
    })
    print(f"UNSIGNED_PREBUILT_PACKAGED_OK archive={archive_name} sha256={archive_sha} bin={bin_sha} sbom={sbom_sha}")


def _screen_manifest_or_provenance_json(label: str, doc: dict, complete_tar_sha: str | None) -> None:
    """Reject any manifest or provenance entry implying SECURITY.md or complete tarball redistribution."""
    if not isinstance(doc, dict):
        raise SystemExit(f"FAIL: Top-level JSON object required in {label}")
    if "source" in doc and isinstance(doc["source"], dict):
        if doc["source"].get("complete_source_uploaded") is not False:
            raise SystemExit(f"FAIL: {label} source.complete_source_uploaded must be false")
    if "explicit_non_claims" in doc and isinstance(doc["explicit_non_claims"], dict):
        if doc["explicit_non_claims"].get("security_md_redistributed_in_artifacts") is not False:
            raise SystemExit(f"FAIL: {label} explicit_non_claims.security_md_redistributed_in_artifacts must be false")
    if "product_source" in doc and isinstance(doc["product_source"], dict):
        if doc["product_source"].get("complete_source_uploaded") is not False:
            raise SystemExit(f"FAIL: {label} product_source.complete_source_uploaded must be false")
    if "subjects" in doc and isinstance(doc["subjects"], list):
        for subj in doc["subjects"]:
            if not isinstance(subj, dict):
                raise SystemExit(f"FAIL: Malformed subject entry in {label}")
            sname = str(subj.get("name") or "")
            ssha = str(subj.get("sha256") or "")
            if is_forbidden_security_md_path(sname) or sname == COMPLETE_SOURCE_TARBALL_NAME:
                raise SystemExit(f"FAIL: Forbidden artifact subject {sname!r} in {label}")
            if complete_tar_sha and ssha == complete_tar_sha:
                raise SystemExit(f"FAIL: Un-uploaded complete tarball digest listed as subject in {label}")

    def walk_filenames(obj: object) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "filename" and isinstance(v, str):
                    if is_forbidden_security_md_path(v) or v == COMPLETE_SOURCE_TARBALL_NAME:
                        raise SystemExit(f"FAIL: Forbidden uploaded filename {v!r} referenced in {label}")
                else:
                    walk_filenames(v)
        elif isinstance(obj, list):
            for item in obj:
                walk_filenames(item)

    walk_filenames(doc)


def run_verify_upload_stage(args: argparse.Namespace) -> None:
    """Mandatory complete staged payload gate run immediately BEFORE every actions/upload-artifact group."""
    if not args.stage_dir or not args.stage_role or not args.expect_file:
        raise SystemExit("FAIL: --stage-dir, --stage-role, and --expect-file are mandatory for --verify-upload-stage")
    stage_dir = Path(args.stage_dir)
    if not stage_dir.is_dir() or stage_dir.is_symlink():
        raise SystemExit(f"FAIL: Upload stage directory missing or symlink: {stage_dir}")

    expected_list = [assert_safe_basename(fn) for fn in args.expect_file]
    expected_set = set(expected_list)
    if len(expected_set) != len(expected_list):
        raise SystemExit("FAIL: Duplicate filename in --expect-file allowlist")
    expected_count = STAGE_ROLE_COUNTS[args.stage_role]
    if len(expected_set) != expected_count:
        raise SystemExit(
            f"FAIL: Upload stage allowlist count {len(expected_set)} != required {expected_count} for role={args.stage_role}"
        )
    if COMPLETE_SOURCE_TARBALL_NAME in expected_set:
        raise SystemExit("FAIL: Unfiltered complete source archive is strictly forbidden in any upload stage")

    actual_set: Set[str] = set()
    for p in stage_dir.iterdir():
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"FAIL: Disallowed non-regular/dir/symlink entry in upload stage {stage_dir.name}: {p.name}")
        if is_forbidden_security_md_path(p.name):
            raise SystemExit(f"FAIL: Forbidden SECURITY.md file present in upload stage: {p.name}")
        actual_set.add(p.name)
    if actual_set != expected_set:
        extra = sorted(actual_set - expected_set)
        missing = sorted(expected_set - actual_set)
        raise SystemExit(
            f"FAIL: Upload stage inventory mismatch role={args.stage_role} extra={extra} missing={missing}"
        )

    for fn in sorted(expected_set):
        fpath = stage_dir / fn
        data = fpath.read_bytes()
        if not data:
            raise SystemExit(f"FAIL: Empty file rejected in upload stage: {fn}")
        fsha = sha256_bytes(data)
        if args.expected_complete_tarball_sha256 and fsha == args.expected_complete_tarball_sha256:
            raise SystemExit(f"FAIL: Complete un-filtered source archive bytes detected in upload stage: {fn}")

        arch_kind = detect_archive_kind(fn, data)
        if arch_kind is not None:
            if args.stage_role == "source_stage":
                if args.expected_filtered_tarball_sha256 and fsha != args.expected_filtered_tarball_sha256:
                    raise SystemExit(f"FAIL: Staged filtered source archive SHA-256 mismatch: {fn}")
                if args.expected_filtered_tarball_bytes and len(data) != int(args.expected_filtered_tarball_bytes):
                    raise SystemExit(f"FAIL: Staged filtered source archive byte length mismatch: {fn}")
                info = inspect_archive_recursive(fn, fn, data, mode="filtered_source", depth=0)
                roots: Set[str] = info["roots"]  # type: ignore[assignment]
                files: Dict[str, bytes] = info["files"]  # type: ignore[assignment]
                if len(roots) != 1 or len(files) != FILTERED_SOURCE_FILE_COUNT:
                    raise SystemExit(
                        f"FAIL: Staged filtered source archive structure mismatch roots={len(roots)} files={len(files)}"
                    )
                rel_names = {k.split("/", 1)[1] for k in files if "/" in k}
                for req in REQUIRED_LEGAL_AND_BUILD_PATHS:
                    if req not in rel_names:
                        raise SystemExit(f"FAIL: Staged filtered source archive missing required path: {req}")
            elif args.stage_role in ("macos_prebuilt", "linux_prebuilt"):
                info = inspect_archive_recursive(fn, fn, data, mode="prebuilt", depth=0)
                roots = info["roots"]  # type: ignore[assignment]
                dirs: Set[str] = info["dirs"]  # type: ignore[assignment]
                files = info["files"]  # type: ignore[assignment]
                if len(roots) != 1:
                    raise SystemExit(f"FAIL: Staged prebuilt archive must have unique root dir: {fn}")
                root_name = next(iter(roots))
                inner_names = {k.split("/", 1)[1] for k in files if "/" in k}
                if dirs != {root_name, f"{root_name}/bin"} or inner_names != {
                    "bin/taintlock", "PREBUILT-SCOPE.txt", "env-receipt.json", "repro-report.json"
                }:
                    raise SystemExit(f"FAIL: Staged prebuilt archive unexpected member structure: {fn}")
            else:
                inspect_archive_recursive(fn, fn, data, mode="strict_nested", depth=0)
            continue

        # Non-archive staged file: strict UTF-8 + JSON/hygiene screening
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SystemExit(f"FAIL: Non-UTF-8 non-archive file rejected in upload stage {fn}: {exc}")

        if fn.endswith("-cyclonedx-1.5.json"):
            try:
                sbom_doc = json.loads(text)
            except Exception as exc:
                raise SystemExit(f"FAIL: Invalid JSON in staged SBOM {fn}: {exc}")
            if not isinstance(sbom_doc, dict) or sbom_doc.get("bomFormat") != "CycloneDX" or sbom_doc.get("specVersion") != "1.5":
                raise SystemExit(f"FAIL: Invalid CycloneDX 1.5 header in staged SBOM {fn}")
            check_public_hygiene(fn, text, allow_purl=True)
        elif fn.endswith(".json"):
            try:
                doc = json.loads(text)
            except Exception as exc:
                raise SystemExit(f"FAIL: Invalid JSON in staged file {fn}: {exc}")
            check_public_hygiene(fn, text, allow_purl=False)
            if args.stage_role == "final_manifest":
                _screen_manifest_or_provenance_json(fn, doc, args.expected_complete_tarball_sha256)
        else:
            check_public_hygiene(fn, text, allow_purl=False)

    print(f"UPLOAD_STAGE_VERIFIED_OK role={args.stage_role} files={len(expected_set)}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--package-prebuilt", action="store_true")
    p.add_argument("--verify-upload-stage", action="store_true")
    p.add_argument("--repo")
    p.add_argument("--expected-commit")
    p.add_argument("--expected-tree")
    p.add_argument("--expected-complete-source-tree-sha256")
    p.add_argument("--expected-complete-tarball-sha256")
    p.add_argument("--expected-complete-tarball-bytes")
    p.add_argument("--expected-filtered-source-tree-sha256")
    p.add_argument("--expected-filtered-tarball-sha256")
    p.add_argument("--expected-filtered-tarball-bytes")
    p.add_argument("--expected-cargo-lock-sha256")
    p.add_argument("--expected-filtered-source-sha256")
    p.add_argument("--expected-filtered-source-bytes")
    p.add_argument("--expected-complete-source-tarball-sha256")
    p.add_argument("--source-date-epoch")
    p.add_argument("--filtered-tarball-name", default="taintlock-v5.1-src-filtered.tar.gz")
    p.add_argument("--platform", choices=["macos-arm64", "linux-x86_64"])
    p.add_argument("--target-triple")
    p.add_argument("--binary-path")
    p.add_argument("--source-tarball")
    p.add_argument("--env-receipt")
    p.add_argument("--repro-report")
    p.add_argument("--target-metadata-json")
    p.add_argument("--release-version", default="v5.1.0-unsigned-rc")
    p.add_argument("--max-glibc-version", default="2.39")
    p.add_argument("--stage-dir")
    p.add_argument("--stage-role", choices=["source_stage", "macos_prebuilt", "linux_prebuilt", "final_manifest"])
    p.add_argument("--expect-file", action="append")
    p.add_argument("--out-dir")
    p.add_argument("--github-output")
    args = p.parse_args()
    if args.verify_upload_stage:
        run_verify_upload_stage(args)
    elif args.package_prebuilt:
        run_package_prebuilt(args)
    else:
        run_source_mode(args)


if __name__ == "__main__":
    main()
