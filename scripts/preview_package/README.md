# Linux x86_64 preview package

Builds and tests an **UNSIGNED** TaintLock preview bundle. Nothing here signs, tags,
uploads or needs root. See [docs/VERSIONING.md](../../docs/VERSIONING.md) for version
labels.

## Install from a bundle

```bash
sha256sum --check taintlock-<version>-linux-x86_64-unsigned.tar.gz.sha256
tar -xzf taintlock-<version>-linux-x86_64-unsigned.tar.gz
cd taintlock-<version>-linux-x86_64-unsigned
./install.sh        # installs to ~/.local/bin/taintlock
./uninstall.sh      # keep the extracted directory if you want this later
```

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

**Requirements:** x86_64 Linux with at least the glibc version in `BUNDLE-INFO`. A build
made on Ubuntu 24.04 needs glibc 2.39, so it does not start on Ubuntu 22.04 or Debian 12.
The installer runs the binary first and stops cleanly if it cannot start.

## Install a published release

The [`install.sh`](../../install.sh) at the repository root downloads a tarball and its
`.sha256` file, compares them, installs the binary to `~/.local/bin` and runs
`taintlock demo`. **No release has been published yet**, so for now it stops and says so unless
you name a release with `--version` or point `TAINTLOCK_RELEASE_BASE_URL` at your own copy.
`./install.sh --help` lists the options.

It checks each redirect before following it, at most five per file. The project's releases may
redirect only to `github.com`, `objects.githubusercontent.com` and
`release-assets.githubusercontent.com`, over HTTPS. A `TAINTLOCK_RELEASE_BASE_URL` may redirect only
within its own scheme, host and port, and not at all over loopback HTTP. This is tested offline;
the redirects of the live GitHub hosts are UNVERIFIED.

It is separate from the `install.sh` inside a bundle. It writes no receipt, replaces an
existing `taintlock` in the target directory, and is undone by deleting that one file. Do not
use both for the same directory: the bundle's `uninstall.sh` stops if the binary changed.

Its tests need an existing Linux x86_64 binary and use only 127.0.0.1 and disposable homes:

```bash
TAINTLOCK_TEST_BIN=target/release/taintlock \
  python3 -B -I scripts/preview_package/test_install_sh.py
```

## Build from source instead

With Rust 1.85+ and a C compiler, from a checkout:

```bash
cargo install --path . --locked     # installs to ~/.cargo/bin
cargo uninstall taintlock
```

## Build and verify a bundle

Needs a clean git checkout, Python 3.12+, `cargo`, a C compiler and `objdump`.

```bash
scripts/preview_package/build_preview_bundle.py --out-dir ../preview-bundle
scripts/preview_package/verify_clean_install.py --bundle-dir ../preview-bundle \
  --report ../clean-install-report.json
```

The output directory must be new or empty and outside the repository. It receives the
tarball, its `.sha256` file and `candidate-manifest.json`.

The bundle includes `THIRD_PARTY_NOTICES.txt`, generated from `cargo metadata` for the
locked dependencies: each crate's name, version, license expression and repository, and the
license files shipped in its package. It does not cover the Rust standard library.

To check reproducibility, build the same commit from a second clone with a separate
`CARGO_TARGET_DIR`, then compare the tarball digests. Expect a match only with the same
Rust toolchain, C compiler, linker and Python zlib.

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
| `platform_confinement` | Dedicated confinement tests on the target host. The smoke test is **not** one, although it does start a Landlock session |
| `live_vendor_compat` | A test with a real vendor client. None has been run |

The manifest is not edited after the build. The verifier writes a separate report.

## Known gaps

* Only Linux x86_64 is packaged. macOS arm64 is queued and unverified. The root `install.sh`
  knows the macOS asset name, but it has not been run on macOS.
* The bundled `README.md` is the repository's own file, so its relative links do not
  resolve inside the bundle.
