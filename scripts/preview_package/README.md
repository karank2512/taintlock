# Preview packages for Linux x86_64 and macOS arm64

Builds and tests an **UNSIGNED** TaintLock preview bundle for the machine it runs on. Nothing
here signs, tags, uploads or needs root. On macOS 27.2.1 (Apple silicon), the builder tests
(22/22), bundle build, clean-install verifier (30/30) and local tarball installation via the
root `install.sh` passed. The live download of v0.1.1 passed on [one hosted macOS 15.8.3
runner](https://github.com/karank2512/taintlock/actions/runs/52998189271/job/164097457477). Browser Gatekeeper behavior
and two-clone reproducibility on macOS remain **UNVERIFIED**. The latest published bundles are on the
[v0.1.1 release](https://github.com/karank2512/taintlock/releases/tag/v0.1.1). See
[docs/VERSIONING.md](../../docs/VERSIONING.md) for version labels.

## Install from a bundle

For example, with version `0.1.1-preview` on Linux x86_64:

```bash
sha256sum --check taintlock-0.1.1-preview-linux-x86_64-unsigned.tar.gz.sha256 &&
  tar -xzf taintlock-0.1.1-preview-linux-x86_64-unsigned.tar.gz &&
  cd taintlock-0.1.1-preview-linux-x86_64-unsigned &&
  ./install.sh &&
  "${PREFIX:-$HOME/.local}/bin/taintlock" demo
```

Or on macOS arm64:

```bash
shasum -a 256 --check taintlock-0.1.1-preview-macos-arm64-unsigned.tar.gz.sha256 &&
  tar -xzf taintlock-0.1.1-preview-macos-arm64-unsigned.tar.gz &&
  cd taintlock-0.1.1-preview-macos-arm64-unsigned &&
  ./install.sh &&
  "${PREFIX:-$HOME/.local}/bin/taintlock" demo
```

Keep the extracted directory if you want to run `./uninstall.sh` later.

Use `--prefix DIR` (or `PREFIX=DIR`) for another location, with the same value for both
scripts. `--help` lists all options.

* A checksum shipped beside a download detects corruption, not a malicious publisher.
  If you got a digest from somewhere you trust, pass it with `--expect-binary-sha256`.
* `install.sh` writes `bin/taintlock` and `share/taintlock/install-receipt` under the
  prefix. It does not edit shell files, policies or platform protections.
* It refuses to replace a `taintlock` it did not install. `--force` replaces it and keeps
  a backup, which `uninstall.sh` puts back.
* `uninstall.sh` removes the binary, the receipt and any empty directories the installer
  created. Policies, audit logs and pending stores are yours and stay in place.

**Requirements**, checked by the installer, which also runs the binary first and stops cleanly
if it cannot start:

* **Linux:** x86_64 with at least the `glibc_floor` in `BUNDLE-INFO`. A build made on Ubuntu
  24.04 needs glibc 2.39, so it does not start on Ubuntu 22.04 or Debian 12.
* **macOS:** Apple silicon with at least the `macos_minos` in `BUNDLE-INFO`. That is the minimum
  the binary declares, not a version it was tested on. The binary has no Developer ID signature
  and is not notarized; at most it has the ad-hoc signature that the linker adds, which names no
  publisher. macOS can block such a file if a browser marked the download as quarantined. The
  installer does not remove that mark.

## Install a published release

The [`install.sh`](../../install.sh) at the repository root downloads a tarball and its
`.sha256` file, compares them, installs the binary to `~/.local/bin` and runs
`taintlock demo`. Without `--version` it installs the release named by the line `PUBLISHED_TAG=` in that script,
currently `v0.1.1`. `TAINTLOCK_RELEASE_BASE_URL` points it at your own copy.
`./install.sh --help` lists the options.

It checks each redirect before following it, at most five per file. The project's releases may
redirect only to `github.com`, `objects.githubusercontent.com` and
`release-assets.githubusercontent.com`, over HTTPS. A `TAINTLOCK_RELEASE_BASE_URL` may redirect only
within its own scheme, host and port, and not at all over loopback HTTP. This is tested offline.
Installing the published v0.1.0 from GitHub was also tried on Linux x86_64 with `curl`, on 30 December
2026. The same with `wget`, or on macOS, is UNVERIFIED.

It is separate from the `install.sh` inside a bundle. It writes no receipt, replaces an
existing `taintlock` in the target directory, and is undone by deleting that one file. Do not
use both for the same directory: the bundle's `uninstall.sh` stops if the binary changed.

Its tests need an existing binary for this host (Linux x86_64 or macOS arm64) and use only 127.0.0.1 and disposable homes:

```bash
TAINTLOCK_TEST_BIN=target/release/taintlock \
  python3 -B -I scripts/preview_package/test_install_sh.py
```

The names, formats and refusals of both platforms are tested without a binary, Rust or a network:

```bash
python3 -B -I scripts/preview_package/test_preview_bundle_builder.py
```

## Build from source instead

With Rust 1.85+ and a C compiler, from a checkout:

```bash
cargo install --path . --locked     # installs to ~/.cargo/bin
cargo uninstall taintlock
```

## Build and verify a bundle

Needs a clean git checkout, Python 3.12+, `cargo` and a C compiler. Linux also needs `objdump`,
and macOS the Xcode command line tools for `otool`. The `python3` that macOS ships is too old.
There is no cross-compilation, so build each bundle on its own platform.

```bash
python3 -B -I scripts/preview_package/build_preview_bundle.py --out-dir ../preview-bundle
python3 -B -I scripts/preview_package/verify_clean_install.py --bundle-dir ../preview-bundle \
  --report ../clean-install-report.json
```

The output directory must be new or empty and outside the repository. It receives the
tarball, its `.sha256` file and `candidate-manifest.json`. For version `0.1.1` the tarballs are:

| Host | Tarball | Recorded requirement |
| :--- | :--- | :--- |
| Linux x86_64 | `taintlock-0.1.1-preview-linux-x86_64-unsigned.tar.gz` | `glibc_floor`, from `objdump` |
| macOS arm64 | `taintlock-0.1.1-preview-macos-arm64-unsigned.tar.gz` | `macos_minos` and `macos_sdk`, from `otool` |

On macOS the build stops if the binary needs a library outside `/usr/lib` and `/System/Library`,
such as one from Homebrew.

The bundle includes `THIRD_PARTY_NOTICES.txt`, generated from `cargo metadata` for the
locked dependencies: each crate's name, version, license expression and repository, and the
license files shipped in its package. It does not cover the Rust standard library.

To check reproducibility, build the same commit from a second clone with a separate
`CARGO_TARGET_DIR`, then compare the tarball digests. Expect a match only with the same
Rust toolchain, C compiler, linker and Python zlib. This has not been tried on macOS.

## What a pass means

`verify_clean_install.py` unpacks the bundle outside any checkout and repeats the full
cycle with an empty home and a populated one. It covers the refusals above, `init`,
`validate`, `doctor`, and a supervised session that holds one **SIMULATED** action. It
then checks approve (0 ledger lines), first resume (1 line), second resume (still 1), a
review killed partway and reopened in each state, and an uninstall that restores the home
exactly.

The manifest keeps four claims separate, and the build establishes none of them:

| Field | What would support it |
| :--- | :--- |
| `hosted_ci` | A hosted CI run for the exact source commit |
| `clean_install` | A passing report whose `tarball_sha256` matches the manifest |
| `platform_confinement` | Dedicated confinement tests on the target host. The smoke test is **not** one, although it does start a Landlock or Seatbelt session |
| `live_vendor_compat` | A test of this bundle with a real vendor client. The few live tests so far are in the [README](../../README.md#supported-platforms-and-clients) |

The manifest is not edited after the build. The verifier writes a separate report.

## Known gaps

* On macOS 27.2.1 (Apple silicon), the arm64 bundle build, clean-install verifier (30/30) and local
  tarball installation via the root `install.sh` passed, and so did the live download of v0.1.1 on
  [one hosted macOS 15.8.3 runner](https://github.com/karank2512/taintlock/actions/runs/52998189271/job/164097457477).
  Browser quarantine/Gatekeeper prompts and two-clone reproducibility
  on macOS remain UNVERIFIED.
* The bundled `README.md` is the repository's own file with its links to files outside the bundle
  pointed at GitHub, at the bundle's source commit. They resolve only once that commit is on GitHub,
  and need a network connection. The published v0.1.0 bundles were built before this change, so the
  relative links in their `README.md` do not resolve.
