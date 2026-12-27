#!/bin/sh
# Download, verify and install one TaintLock release for the current user, then run the
# offline demo. No root, no account, no key. Nothing but the binary is written, and shell
# files are not edited.
#
# This script checks a download against the SHA-256 file published beside it. That detects
# corruption, not a malicious publisher. It does not verify a signature: every asset name it
# knows ends in "-unsigned". Whether a release is an unsigned preview or a signed build is
# decided when the release is published, so a signed release needs a change here first.
#
# Everything runs from main on the last line, so a partly downloaded script does nothing.
set -eu

RELEASES=https://github.com/karank2512/taintlock/releases/download
# Tag installed when none is given. Empty until a release has been published.
PUBLISHED_TAG=
# Tag expected at an overridden release URL. Same version as Cargo.toml.
TREE_TAG=v0.1.0

usage() {
    cat <<'USAGE'
Usage: install.sh [--version TAG] [--no-demo]

  --version TAG   Release to install, for example v0.1.0 (or set TAINTLOCK_VERSION).
                  Required while no release has been published as the default
  --no-demo       Do not run `taintlock demo` after installing
  -h, --help      Print this help

Environment:
  TAINTLOCK_INSTALL_DIR        Absolute target directory (default: $HOME/.local/bin)
  TAINTLOCK_RELEASE_BASE_URL   Other release location, laid out as URL/TAG/ASSET. Must be
                               https, or http on 127.0.0.1 or localhost for tests

Supported: Linux x86_64 and macOS arm64. Needs curl or wget, tar, and sha256sum or shasum.
An existing taintlock file in the target directory is replaced.

Releases handled by this script are UNSIGNED previews. The SHA-256 file beside a download
detects corruption, not a malicious publisher. Whether a release is signed is decided when it
is published, not by this script.

If the demo fails, the binary stays installed and the demo's exit status is returned.
USAGE
}

die() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}

have() {
    command -v "$1" >/dev/null 2>&1
}

cleanup() {
    [ -z "$stage" ] || rm -f -- "$stage"
    [ -z "$work" ] || rm -rf -- "$work"
    stage=
    work=
}

check_base_url() {
    case $1 in
        *[!A-Za-z0-9._~:/%+-]*) die "TAINTLOCK_RELEASE_BASE_URL has unsupported characters" ;;
        https://[A-Za-z0-9]*) loopback=0 ;;
        http://*)
            authority=${1#http://}
            authority=${authority%%/*}
            case $authority in
                127.0.0.1 | localhost) ;;
                127.0.0.1:* | localhost:*)
                    case ${authority#*:} in
                        '' | *[!0-9]*) die "TAINTLOCK_RELEASE_BASE_URL has a bad port" ;;
                    esac
                    ;;
                *) die "TAINTLOCK_RELEASE_BASE_URL must use https (http only on loopback)" ;;
            esac
            loopback=1
            ;;
        *) die "TAINTLOCK_RELEASE_BASE_URL must be an https URL" ;;
    esac
}

# fetch URL FILE: HTTPS stays HTTPS across redirects. Loopback HTTP uses no proxy and
# follows no redirect, so it cannot leave this machine.
fetch() {
    if have curl; then
        if [ "$loopback" -eq 1 ]; then
            curl -gfsSL --proto '=http' --noproxy '*' --max-redirs 0 -o "$2" "$1"
        else
            curl -gfsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 \
                -o "$2" "$1"
        fi
    elif [ "$loopback" -eq 1 ]; then
        wget -nv --no-proxy --max-redirect=0 --tries=1 -O "$2" "$1"
    else
        # wget cannot limit redirects to HTTPS, so read them from its log.
        if ! wget -nv -S --tries=2 --timeout=30 -o "$work/wget.log" -O "$2" "$1"; then
            cat "$work/wget.log" >&2
            return 1
        fi
        if grep -i 'location: *http:' "$work/wget.log" >&2; then
            return 1
        fi
    fi
}

sha256_of() {
    if have sha256sum; then
        sum=$(sha256sum <"$1")
    else
        sum=$(shasum -a 256 <"$1")
    fi
    printf '%s\n' "${sum%% *}"
}

# Accept regular files and directories below the expected directory, and one binary.
check_archive() {
    unsafe="unsafe or unexpected archive; nothing was installed"
    LC_ALL=C tar -tzf "$1" >"$work/names" 2>/dev/null || die "$unsafe"
    LC_ALL=C tar -tvzf "$1" >"$work/types" 2>/dev/null || die "$unsafe"
    while IFS= read -r entry; do
        case $entry in
            *[!A-Za-z0-9._/-]* | *..*) die "$unsafe" ;;
            "$root" | "$root"/*) ;;
            *) die "$unsafe" ;;
        esac
    done <"$work/names"
    while IFS= read -r entry; do
        case $entry in
            -* | d*) ;;
            *) die "$unsafe" ;;
        esac
    done <"$work/types"
    [ "$(grep -cxF -- "$root/taintlock" "$work/names" || :)" = 1 ] || die "$unsafe"
}

main() {
    tag=${TAINTLOCK_VERSION:-}
    demo=1
    while [ $# -gt 0 ]; do
        case $1 in
            --version)
                { [ $# -ge 2 ] && [ -n "$2" ]; } || die "--version needs a tag"
                tag=$2
                shift 2
                ;;
            --no-demo) demo=0; shift ;;
            -h | --help) usage; exit 0 ;;
            *) usage >&2; die "unknown argument: $1" ;;
        esac
    done

    base=$RELEASES
    if [ -n "${TAINTLOCK_RELEASE_BASE_URL:-}" ]; then
        base=${TAINTLOCK_RELEASE_BASE_URL%/}
        tag=${tag:-$TREE_TAG}
    fi
    check_base_url "$base"
    tag=${tag:-$PUBLISHED_TAG}
    [ -n "$tag" ] || die "there is no published release to install by default.
Name one with --version TAG, or build from source: cargo install --path . --locked"

    version=${tag#v}
    case $version in
        *[!A-Za-z0-9.-]* | *..* | *.) die "not a release version: $tag" ;;
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) die "not a release version: $tag" ;;
    esac
    tag=v$version
    # Packages of a plain version are named X.Y.Z-preview. See docs/VERSIONING.md.
    case $version in
        *-*) package=$version ;;
        *) package=$version-preview ;;
    esac

    host=$(uname -s)/$(uname -m)
    case $host in
        Linux/x86_64) platform=linux-x86_64 ;;
        Darwin/arm64) platform=macos-arm64 ;;
        *) die "unsupported platform $host (supported: Linux/x86_64, Darwin/arm64)" ;;
    esac

    if [ -n "${TAINTLOCK_INSTALL_DIR:-}" ]; then
        dir=$TAINTLOCK_INSTALL_DIR
    else
        [ -n "${HOME:-}" ] || die "HOME is unset; set TAINTLOCK_INSTALL_DIR"
        dir=$HOME/.local/bin
    fi
    newline='
'
    case $dir in
        *:* | *"$newline"*) die "the install directory must be an absolute path without ':'" ;;
        /*) ;;
        *) die "the install directory must be an absolute path without ':'" ;;
    esac
    dest=$dir/taintlock
    if [ -L "$dest" ] || { [ -e "$dest" ] && [ ! -f "$dest" ]; }; then
        die "$dest is not a regular file; move it away first"
    fi

    have curl || have wget || die "curl or wget is required"
    have sha256sum || have shasum || die "sha256sum or shasum is required"
    have tar || die "tar is required"

    root=taintlock-$package-$platform-unsigned
    asset=$root.tar.gz
    url=$base/$tag/$asset

    work=
    stage=
    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    work=$(mktemp -d "${TMPDIR:-/tmp}/taintlock-install.XXXXXX")

    printf 'Downloading %s\n' "$url"
    fetch "$url.sha256" "$work/sum" ||
        die "could not download $url.sha256; is $tag published for $platform?"
    line=$(cat "$work/sum")
    expected=${line%% *}
    case $expected in
        *[!0-9a-f]*) die "malformed checksum file; nothing was installed" ;;
    esac
    { [ "${#expected}" -eq 64 ] && [ "$line" = "$expected  $asset" ]; } ||
        die "malformed checksum file; nothing was installed"
    fetch "$url" "$work/archive" || die "could not download $url"
    actual=$(sha256_of "$work/archive")
    [ "$actual" = "$expected" ] || die "SHA-256 mismatch; nothing was installed
  expected $expected
  actual   $actual"
    printf 'Verified SHA-256 %s (UNSIGNED preview)\n' "$actual"

    # Only the binary leaves the archive, through a pipe, so no path in it is ever written.
    # It must run here before it replaces anything.
    check_archive "$work/archive"
    mkdir -p -- "$dir"
    stage=$(mktemp "$dir/.taintlock-install.XXXXXX")
    tar -xzOf "$work/archive" "$root/taintlock" >"$stage"
    chmod 755 "$stage"
    if ! reported=$("$stage" --version 2>"$work/error"); then
        cat "$work/error" >&2
        die "the binary does not run on this system; nothing was installed
If a GLIBC version is reported missing above, this system's glibc is older than the build needs."
    fi
    [ "$reported" = "taintlock $version" ] ||
        die "the archive holds '$reported', not $version; nothing was installed"
    mv -f -- "$stage" "$dest"
    stage=
    cleanup

    printf 'Installed %s to %s\n' "$reported" "$dest"
    case :${PATH:-}: in
        *":$dir:"*) ;;
        *)
            quoted=$(printf '%s\n' "$dir" | sed "s/'/'\\\\''/g")
            printf '\n%s is not on your PATH. Add it with:\n' "$dir"
            printf "  export PATH='%s':\"\$PATH\"\n" "$quoted"
            ;;
    esac

    if [ "$demo" -eq 0 ]; then
        printf '\nSee it work offline: taintlock demo\n'
        return 0
    fi
    printf '\nRunning the offline demo: taintlock demo\n\n'
    status=0
    "$dest" demo </dev/null || status=$?
    if [ "$status" -ne 0 ]; then
        printf 'install.sh: %s is installed, but the demo exited with status %s\n' \
            "$dest" "$status" >&2
        exit "$status"
    fi
}

main "$@"
