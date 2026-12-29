# Versioning

TaintLock has one software version: `package.version` in `Cargo.toml`. It is currently
`0.1.0`. Every other version string is derived from it or is unrelated to it.

## What each label means

| Label | Example | Source | Software version? |
| :--- | :--- | :--- | :--- |
| Cargo version | `0.1.0` | `Cargo.toml` | **Yes, the only one** |
| CLI output | `taintlock 0.1.0` | Compiled in from `Cargo.toml` | Same value |
| Package version | `0.1.0-preview` | Cargo version, plus `-preview` if it has no pre-release part | Derived |
| Tarball | `taintlock-0.1.0-preview-linux-x86_64-unsigned.tar.gz` | Package version, platform (`linux-x86_64` or `macos-arm64`), signing status | Derived |
| Candidate ID | `taintlock-0.1.0-preview+g<commit12>.linux-x86_64.unsigned` | Package version, source commit, platform, signing status | Derived; names one source commit |
| Git tag | none yet | `v` + exact Cargo version | Must match when created |
| Planning and validation labels | `v5`, `v5.1.0-unsigned-rc` | Historical validation labels and one frozen workflow | **No** |

The historical validation labels are not semver, do not
order against Cargo versions, and must not appear in `Cargo.toml`, package names, tags or
release titles. There has been no TaintLock 5.x release.

`.github/workflows/release-validate-unsigned-r2.yml` uses `v5.1.0-unsigned-rc` and
`taintlock-v5.1-src-filtered.tar.gz` for an unsigned validation of frozen commit
`509afc1a`. The binary in that validation reports `0.1.0`. The workflow and the
`scripts/release_unsigned/` helpers it pins by SHA-256 stay unchanged as a historical
record. Relabelling them would break the pins and rewrite the evidence.

## Rules

1. The preview builder reads the version from `Cargo.toml` and stops if
   `taintlock --version` disagrees. There is no option to override it.
2. While the version has no pre-release part, `-preview` marks the package as a preview
   build. The CLI still prints `0.1.0`, so quote the candidate ID in bug reports.
3. A candidate is identified by its candidate ID **and** tarball SHA-256. Two candidates
   can share a version, never a source commit and digest.
4. A tag is `v` plus the exact Cargo version at the tagged commit. `v0.1.0-preview` is
   therefore not a valid tag while `Cargo.toml` says `0.1.0`.
5. A published version is never reused for different contents.

## Proposed first public preview: `0.2.0-preview.1`

This is a proposal. This change does not edit `Cargo.toml` or create a tag.

`0.1.0` has already named builds of many commits, including the frozen validation above,
so it cannot identify one release. Before the first public preview, set `Cargo.toml` and
the `taintlock` entry in `Cargo.lock` to `0.2.0-preview.1` in one reviewed commit. Every
label then agrees:

| Label | Value |
| :--- | :--- |
| Cargo version | `0.2.0-preview.1` |
| CLI output | `taintlock 0.2.0-preview.1` |
| Tarball | `taintlock-0.2.0-preview.1-linux-x86_64-unsigned.tar.gz` |
| Candidate ID | `taintlock-0.2.0-preview.1+g<commit12>.linux-x86_64.unsigned` |
| Git tag, after approval | `v0.2.0-preview.1` |

Later previews use `0.2.0-preview.2` and so on. `0.2.0` follows them in semver order.
