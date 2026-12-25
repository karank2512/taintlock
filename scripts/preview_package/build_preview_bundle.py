#!/usr/bin/env python3
"""Build an UNSIGNED Linux x86_64 TaintLock preview bundle.

Produces, in a new directory outside the repository:
  taintlock-<semver>-preview-linux-x86_64-unsigned.tar.gz
  taintlock-<semver>-preview-linux-x86_64-unsigned.tar.gz.sha256
  candidate-manifest.json

No signing, tagging, uploading or root access. The tarball depends only on the source
commit, the toolchain and this script; host facts go in the manifest alone. The manifest
records what was built. It never claims a verification that this script did not run.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
TARGET = "x86_64-unknown-linux-gnu"
# Everything that decides the compiled product, recorded as git object ids.
PRODUCT_PATHS = ["Cargo.toml", "Cargo.lock", "src"]
# Only these variables reach cargo, so ambient RUSTFLAGS, CARGO_PROFILE_* or
# RUSTC_WRAPPER cannot silently change the binary.
ENV_ALLOW = [
    "PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "TMPDIR",
    "CARGO_BUILD_JOBS", "CARGO_NET_OFFLINE", "HTTPS_PROXY", "https_proxy",
    "SSL_CERT_FILE",
]

LICENSE_NAME = re.compile(r"(un)?licen[cs]e|notice|copying|copyright", re.IGNORECASE)


def fail(message):
    raise SystemExit(f"FAIL: {message}")


def run(cmd, **kwargs):
    proc = subprocess.run(cmd, cwd=REPO, text=True, capture_output=True, **kwargs)
    if proc.returncode != 0:
        fail(f"{cmd[0]} {cmd[1]} exited {proc.returncode}:\n{proc.stderr.strip()}")
    return proc.stdout.strip()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def preview_version(cargo_version):
    """`0.1.0` -> `0.1.0-preview`; a version that is already a pre-release is unchanged."""
    return cargo_version if "-" in cargo_version else f"{cargo_version}-preview"


def cargo_env(target_dir):
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["LC_ALL"] = "C"
    return env


def build_binary(target_dir):
    env = cargo_env(target_dir)
    cargo_home = Path(env.get("CARGO_HOME") or Path(env["HOME"]) / ".cargo").resolve()
    sysroot = run(["rustc", "--print", "sysroot"], env=env)
    # Local paths would otherwise be embedded in panic messages and C asserts.
    remaps = [
        (str(REPO), "/build/src"),
        (str(cargo_home), "/build/cargo"),
        (str(target_dir), "/build/target"),
        (sysroot, "/build/rustc"),
    ]
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        f"--remap-path-prefix={old}={new}" for old, new in remaps
    )
    if any(" " in old for old, _ in remaps):
        fail("build paths containing spaces are not supported (CFLAGS is space separated)")
    env["CFLAGS"] = " ".join(f"-ffile-prefix-map={old}={new}" for old, new in remaps)

    print("+ cargo build --locked --release", flush=True)
    proc = subprocess.run(
        ["cargo", "build", "--locked", "--release", "--target", TARGET, "--bin", "taintlock"],
        cwd=REPO, env=env,
    )
    if proc.returncode != 0:
        fail(f"cargo build exited {proc.returncode}")
    binary = target_dir / TARGET / "release" / "taintlock"
    data = binary.read_bytes()
    leaked = [new for old, new in remaps if old.encode() in data]
    if leaked or str(Path.home()).encode() in data:
        fail(f"binary embeds local build paths (expected remaps: {leaked or 'home directory'})")
    toolchain = {
        "rustc": run(["rustc", "--version"], env=env),
        "cargo": run(["cargo", "--version"], env=env),
        "cc": run(["cc", "--version"], env=env).splitlines()[0],
    }
    return binary, data, toolchain


def inspect_abi(binary):
    symbols = run(["objdump", "-T", str(binary)])
    versions = {
        tuple(int(p) for p in v.split(".")) for v in re.findall(r"GLIBC_(\d+(?:\.\d+)+)", symbols)
    }
    if not versions:
        fail("no GLIBC symbol versions found; cannot state a GLIBC floor")
    ldd = run(["ldd", str(binary)])
    if "not found" in ldd:
        fail(f"unresolved shared library:\n{ldd}")
    # Load addresses vary per run and library paths per distribution; keep the names.
    libraries = sorted({Path(line.split()[0]).name for line in ldd.splitlines() if line.strip()})
    return ".".join(str(p) for p in max(versions)), libraries


def compiled_packages(metadata):
    """Packages reachable from the root through normal and build dependencies."""
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    root = metadata["resolve"]["root"]
    seen, queue = {root}, [root]
    while queue:
        for dep in nodes[queue.pop()]["deps"]:
            shipped = any(kind["kind"] != "dev" for kind in dep["dep_kinds"])
            if shipped and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                queue.append(dep["pkg"])
    packages = [p for p in metadata["packages"] if p["id"] in seen - {root}]
    return sorted(packages, key=lambda p: (p["name"], p["version"], p["id"]))


def license_files(package):
    """License and notice files anywhere in one crate package, by relative path."""
    root = Path(package["manifest_path"]).parent
    found = {p for p in root.rglob("*") if LICENSE_NAME.match(p.name)}
    if package["license_file"]:
        found.add(root / package["license_file"])
    texts = []
    for path in sorted(found, key=lambda p: p.relative_to(root).as_posix()):
        if path.is_symlink() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        texts.append((path.relative_to(root).as_posix(), text.strip("\n") + "\n"))
    return texts


def render_notices(packages):
    """One entry per crate, then every distinct license text once, in order of first use."""
    # Cargo's older `MIT/Apache-2.0` form means OR; it is written as a valid SPDX expression.
    entries, texts = [], {}
    for package in packages:
        files = [(name, texts.setdefault(text, len(texts) + 1))
                 for name, text in license_files(package)]
        listed = [f"  {name}: text {number}" for name, number in files]
        entries.append("\n".join([
            f"{package['name']} {package['version']}",
            f"  License: {(package['license'] or 'not declared').replace('/', ' OR ')}",
            f"  Repository: {package['repository'] or 'not declared'}",
            *(listed or ["  The crate package contains no license file."]),
        ]))
    rule = "=" * 78
    bodies = [f"{rule}\nText {number}\n{rule}\n{text}" for text, number in texts.items()]
    return "\n".join([
        "THIRD-PARTY NOTICES",
        "",
        "Rust crates resolved for the TaintLock binary, including crates that run only while",
        "it is built. Fields and texts come from the published crate packages. The Rust",
        "standard library is not listed; see https://www.rust-lang.org/policies/licenses.",
        "",
        f"Crates: {len(packages)}",
        "",
        "\n\n".join(entries),
        "",
        "LICENSE TEXTS",
        "",
        "\n".join(bodies),
    ])


def third_party_notices(target_dir):
    env = cargo_env(target_dir)
    # The build fetched only what it compiles, while `cargo metadata` also reads
    # dev-dependencies. Fetch those first so that the listing itself is offline.
    run(["cargo", "fetch", "--locked", "--target", TARGET], env=env)
    metadata = json.loads(run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
         "--filter-platform", TARGET], env=env))
    notices = render_notices(compiled_packages(metadata))
    cargo_home = Path(env.get("CARGO_HOME") or Path(env["HOME"]) / ".cargo")
    private = {str(p) for base in (REPO, target_dir, cargo_home, Path.home())
               for p in (base, base.resolve())}
    if any(path in notices for path in private):
        fail("THIRD_PARTY_NOTICES.txt contains a local path")
    return notices.encode()


def read_optional(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return "unavailable"


def make_tarball(root_name, members, epoch):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        def add(name, mode, data=None):
            info = tarfile.TarInfo(name)
            info.mode, info.mtime = mode, epoch
            info.uid = info.gid = 0
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

        add(root_name, 0o755)
        for name, (mode, data) in sorted(members.items()):
            add(f"{root_name}/{name}", mode, data)
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=packed, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(raw.getvalue())
    return packed.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out-dir", required=True, type=Path,
                        help="new or empty directory outside the repository")
    parser.add_argument("--target-dir", type=Path,
                        help="cargo target directory (default: $CARGO_TARGET_DIR, else target/)")
    args = parser.parse_args()

    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        fail("this script builds on Linux x86_64 only")
    out_dir = args.out_dir.resolve()
    if out_dir == REPO or REPO in out_dir.parents:
        fail("--out-dir must be outside the repository")
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        fail("--out-dir must be new or empty; previous candidates are never overwritten")
    if run(["git", "status", "--porcelain", "--untracked-files=all"]):
        fail("the work tree is not clean, so no commit describes this source")
    commit = run(["git", "rev-parse", "HEAD"])
    epoch = int(run(["git", "show", "-s", "--format=%ct", "HEAD"]))

    cargo_version = tomllib.loads((REPO / "Cargo.toml").read_text())["package"]["version"]
    target_dir = (args.target_dir or Path(os.environ.get("CARGO_TARGET_DIR") or REPO / "target"))
    binary, binary_data, toolchain = build_binary(target_dir.resolve())
    notices = third_party_notices(target_dir.resolve())
    if run(["git", "status", "--porcelain", "--untracked-files=all"]) or run(
        ["git", "rev-parse", "HEAD"]
    ) != commit:
        fail("the source changed during the build")

    version_output = run([str(binary), "--version"])
    if version_output != f"taintlock {cargo_version}":
        fail(f"`taintlock --version` printed {version_output!r}, Cargo.toml says {cargo_version}")
    glibc_floor, libraries = inspect_abi(binary)

    semver = preview_version(cargo_version)
    root_name = f"taintlock-{semver}-linux-x86_64-unsigned"
    candidate_id = f"taintlock-{semver}+g{commit[:12]}.linux-x86_64.unsigned"
    info = {
        "product": "taintlock",
        "cargo_version": cargo_version,
        "candidate_id": candidate_id,
        "source_commit": commit,
        "target": TARGET,
        "glibc_floor": glibc_floor,
        "signed": "no",
    }
    members = {
        "taintlock": (0o755, binary_data),
        "LICENSE": (0o644, (REPO / "LICENSE").read_bytes()),
        "THIRD_PARTY_NOTICES.txt": (0o644, notices),
        "README.md": (0o644, (REPO / "README.md").read_bytes()),
        "install.sh": (0o755, (HERE / "install.sh").read_bytes()),
        "uninstall.sh": (0o755, (HERE / "uninstall.sh").read_bytes()),
        "BUNDLE-INFO": (0o644, "".join(f"{k}={v}\n" for k, v in info.items()).encode()),
    }
    members["SHA256SUMS"] = (
        0o644,
        "".join(f"{sha256(d)}  {n}\n" for n, (_, d) in sorted(members.items())).encode(),
    )
    tarball = make_tarball(root_name, members, epoch)
    tarball_name = f"{root_name}.tar.gz"
    tarball_sha = sha256(tarball)

    unverified = "not established by this build; "
    manifest = {
        "schema": "taintlock-preview-candidate-manifest-v1",
        "candidate_id": candidate_id,
        "unsigned": True,
        "signature": None,
        "source": {
            "commit": commit,
            "commit_time_unix": epoch,
            "git_objects": {p: run(["git", "rev-parse", f"HEAD:{p}"]) for p in PRODUCT_PATHS},
        },
        "control_scripts_sha256": {
            p.name: sha256(p.read_bytes())
            for p in [Path(__file__).resolve(), HERE / "install.sh", HERE / "uninstall.sh",
                      HERE / "verify_clean_install.py"]
        },
        "version": {
            "cargo_toml": cargo_version,
            "cli_output": version_output,
            "package": semver,
            "git_tag": None,
        },
        "toolchain": toolchain,
        "binary": {
            "sha256": sha256(binary_data),
            "bytes": len(binary_data),
            "shared_libraries": libraries,
        },
        "tarball": {"name": tarball_name, "sha256": tarball_sha, "bytes": len(tarball)},
        "bundle_files": {n: sha256(d) for n, (_, d) in sorted(members.items())},
        "platform": {
            "os": "linux",
            "arch": "x86_64",
            "target": TARGET,
            "glibc_floor": glibc_floor,
            "build_host": {
                "kernel": platform.release(),
                "lsm": read_optional("/sys/kernel/security/lsm"),
                "glibc": " ".join(platform.libc_ver()),
            },
        },
        "verification_scope": {
            "hosted_ci": {
                "status": "not_run",
                "note": unverified + "check hosted CI for this exact commit",
            },
            "clean_install": {
                "status": "not_run",
                "note": unverified + "see a verify_clean_install.py report naming this tarball_sha256",
            },
            "platform_confinement": {
                "status": "unverified",
                "note": unverified + "a passing install or simulated workflow is not confinement evidence",
            },
            "live_vendor_compat": {
                "status": "unverified",
                "note": "no live vendor client, account or model completion was used",
            },
        },
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / tarball_name).write_bytes(tarball)
    (out_dir / f"{tarball_name}.sha256").write_text(f"{tarball_sha}  {tarball_name}\n")
    (out_dir / "candidate-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"candidate      {candidate_id}")
    print(f"binary sha256  {manifest['binary']['sha256']}")
    print(f"tarball sha256 {tarball_sha}")
    print(f"glibc floor    {glibc_floor}")
    print(f"UNSIGNED bundle written to {out_dir}")


if __name__ == "__main__":
    sys.exit(main())
