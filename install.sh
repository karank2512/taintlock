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
# Tag installed when none is given.
PUBLISHED_TAG=v0.1.1
# Tag expected at an overridden release URL. Same version as Cargo.toml.
TREE_TAG=v0.1.1
MAX_REDIRECTS=5
blank=$(printf ' \t')
return=$(printf '\r')

usage() {
    cat <<'USAGE'
Usage: install.sh [--version TAG] [--no-demo]

  --version TAG   Release to install, for example v0.1.1 (or set TAINTLOCK_VERSION).
                  Default: the latest release named in this script
  --no-demo       Do not run `taintlock demo` after installing
  -h, --help      Print this help

Environment:
  TAINTLOCK_INSTALL_DIR        Absolute target directory (default: $HOME/.local/bin)
  TAINTLOCK_RELEASE_BASE_URL   Other release location, laid out as URL/TAG/ASSET. Must be
                               https, or http on 127.0.0.1 or localhost for tests
                               Redirects must stay on the same https host and port

Supported: Linux x86_64 and macOS arm64. Needs curl or GNU wget, tar, and sha256sum or shasum.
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

# Set origin to the scheme, host and port of an https URL.
set_origin() {
    origin=${1#https://}
    origin=${origin%%[/?]*}
    origin=https://${origin%:443}
}

# The project's releases may redirect to GitHub's download hosts. A download of v0.1.0 with curl
# on Linux was redirected to release-assets.githubusercontent.com. GitHub can change that, and a
# host outside this list is refused. An overridden location, even one naming the same URL, may
# redirect only within its own scheme, host and port.
redirect_allowed() {
    set_origin "$base"
    base_origin=$origin
    set_origin "$1"
    if [ "$custom_base" -eq 0 ]; then
        case $origin in
            https://github.com | https://objects.githubusercontent.com | \
                https://release-assets.githubusercontent.com) return 0 ;;
        esac
        return 1
    fi
    [ "$origin" = "$base_origin" ]
}

# request URL FILE: one request, never a redirect. Sets hop_status, hop_location and
# hop_locations from the last response. Loopback HTTP uses no proxy, so it cannot leave
# this machine.
request() {
    : >"$2"
    : >"$work/headers"
    hop_exit=0
    if have curl; then
        if [ "$loopback" -eq 1 ]; then
            set -- "$@" --proto '=http' --noproxy '*'
        else
            set -- "$@" --proto '=https' --connect-timeout 30
        fi
        hop_url=$1 hop_file=$2
        shift 2
        # --no-location overrides a curlrc that turns redirects on.
        curl -gfsS --no-location --max-redirs 0 "$@" -D "$work/headers" -o "$hop_file" \
            "$hop_url" || hop_exit=$?
    else
        if [ "$loopback" -eq 1 ]; then
            set -- "$@" --no-proxy --tries=1
        else
            set -- "$@" --tries=2 --timeout=30
        fi
        hop_url=$1 hop_file=$2
        shift 2
        # The log holds the response headers. Exit status 8 covers a redirect not followed.
        wget -nv -S --max-redirect=0 "$@" -o "$work/headers" -O "$hop_file" "$hop_url" ||
            hop_exit=$?
    fi

    hop_status=
    hop_location=
    hop_locations=0
    while IFS=$blank read -r field value || [ -n "$field" ]; do
        field=${field%"$return"}
        value=${value%"$return"}
        case $field in
            HTTP/*)
                hop_status=${value%% *}
                hop_location=
                hop_locations=0
                ;;
            [Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:*)
                hop_location=${field#*:}${value:+ $value}
                [ "$field" != "${field%:}" ] && hop_location=$value
                hop_locations=$((hop_locations + 1))
                ;;
        esac
    done <"$work/headers"

    case $hop_exit/$hop_status in
        0/200 | 0/30[12378] | 8/30[12378]) return 0 ;;
    esac
    have curl || cat "$work/headers" >&2
    return 1
}

refuse() {
    printf 'install.sh: refused a redirect: %s\n' "$1" >&2
    return 1
}

# next_url URL: set next from hop_location, resolved against URL, or refuse it.
next_url() {
    [ "$hop_locations" -eq 1 ] && [ -n "$hop_location" ] || {
        refuse "it needs exactly one Location"
        return 1
    }
    case $hop_location in
        *[!A-Za-z0-9._~:/?\&=%+,\;@-]*)
            refuse "its Location has unsupported characters"
            return 1
            ;;
    esac
    set_origin "$1"
    path=${1#https://}
    path=${path%%\?*}
    case $path in
        */*) path=/${path#*/} ;;
        *) path=/ ;;
    esac
    case $hop_location in
        https://*) next=$hop_location ;;
        //*) next=https:$hop_location ;;
        /*) next=$origin$hop_location ;;
        \?*) next=$origin$path$hop_location ;;
        *)
            # A colon in the first segment makes it a URL with another scheme.
            case ${hop_location%%[/?]*} in
                *:*)
                    refuse "$hop_location is not an https URL"
                    return 1
                    ;;
            esac
            next=$origin${path%/*}/$hop_location
            ;;
    esac
    redirect_allowed "$next" || {
        set_origin "$next"
        refuse "$origin is not an allowed host for this release"
        return 1
    }
}

# fetch URL FILE: neither client follows redirects itself, so that every destination is
# checked before it is contacted.
fetch() {
    next=$1
    hops=0
    while :; do
        request "$next" "$2" || return 1
        [ "$hop_status" != 200 ] || return 0
        if [ "$loopback" -eq 1 ]; then
            refuse "loopback http does not allow one"
            return 1
        fi
        if [ "$hops" -ge "$MAX_REDIRECTS" ]; then
            refuse "too many redirects"
            return 1
        fi
        hops=$((hops + 1))
        next_url "$next" || return 1
    done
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
    custom_base=0
    if [ -n "${TAINTLOCK_RELEASE_BASE_URL:-}" ]; then
        base=${TAINTLOCK_RELEASE_BASE_URL%/}
        custom_base=1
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
