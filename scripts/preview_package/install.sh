#!/bin/sh
# User-local installer for an UNSIGNED TaintLock preview bundle (Linux x86_64 or macOS arm64).
#
# Writes exactly two files: $PREFIX/bin/taintlock and
# $PREFIX/share/taintlock/install-receipt (plus a backup of any binary that --force
# replaced). It never needs root, uses no network, edits no shell or user config, and
# changes no platform protection.
set -eu
LC_ALL=C
export LC_ALL

usage() {
    cat <<'USAGE'
Usage: ./install.sh [--prefix DIR] [--expect-binary-sha256 HEX] [--force]

  --prefix DIR                 Install to DIR/bin/taintlock (default: $PREFIX, else $HOME/.local)
  --expect-binary-sha256 HEX   Also require this digest, obtained separately from the bundle
  --force                      Replace a taintlock binary this installer did not create. The old
                               file is kept as a backup and restored by uninstall.sh.

The bundle is UNSIGNED. SHA256SUMS detects corruption, not a malicious publisher.
USAGE
}
die() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}
sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        _line=$(sha256sum <"$1")
    else
        _line=$(shasum -a 256 <"$1") # macOS
    fi || die "could not hash $1"
    printf '%s\n' "${_line%% *}"
}
sha_stdin() {
    if command -v sha256sum >/dev/null 2>&1; then
        _line=$(sha256sum)
    else
        _line=$(shasum -a 256) # macOS
    fi || die "could not hash SHA256SUMS"
    printf '%s\n' "${_line%% *}"
}
check_sums() { # check the seven expected entries in SHA256SUMS exactly once; only GNU sha256sum has --check --strict
    _seen=
    _rebuilt=
    _nl='
'
    while IFS= read -r _entry || [ -n "$_entry" ]; do
        case $_entry in
            *"  "*) ;;
            *)
                printf 'install.sh: malformed SHA256SUMS line\n' >&2
                return 1
                ;;
        esac
        _name=${_entry#*"  "}
        case $_name in
            BUNDLE-INFO | LICENSE | README.md | THIRD_PARTY_NOTICES.txt | install.sh | taintlock | uninstall.sh) ;;
            *)
                printf 'install.sh: unexpected SHA256SUMS entry: %s\n' "$_name" >&2
                return 1
                ;;
        esac
        case " $_seen " in
            *" $_name "*)
                printf 'install.sh: duplicate SHA256SUMS entry: %s\n' "$_name" >&2
                return 1
                ;;
        esac
        { [ -f "$here/$_name" ] && [ ! -L "$here/$_name" ] && [ "$_entry" = "$(sha_of "$here/$_name")  $_name" ]; } || {
            printf 'install.sh: SHA256SUMS does not match: %s\n' "$_name" >&2
            return 1
        }
        _seen="$_seen $_name"
        _rebuilt="${_rebuilt}${_entry}${_nl}"
    done <"$here/SHA256SUMS"
    for _req in BUNDLE-INFO LICENSE README.md THIRD_PARTY_NOTICES.txt install.sh taintlock uninstall.sh; do
        case " $_seen " in
            *" $_req "*) ;;
            *)
                printf 'install.sh: SHA256SUMS is missing required entry: %s\n' "$_req" >&2
                return 1
                ;;
        esac
    done
    [ "$(printf '%s' "$_rebuilt" | sha_stdin)" = "$(sha_of "$here/SHA256SUMS")" ] || {
        printf 'install.sh: SHA256SUMS contains unexpected raw bytes\n' >&2
        return 1
    }
}
field() { # field FILE KEY: read one key=value line as data; the file is never sourced
    sed -n "s/^$2=//p" "$1" | head -n 1
}

prefix=${PREFIX:-}
force=0
expected=
while [ $# -gt 0 ]; do
    case $1 in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; prefix=$2; shift 2 ;;
        --expect-binary-sha256) [ $# -ge 2 ] || die "$1 needs a digest"; expected=$2; shift 2 ;;
        --force) force=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

host=$(uname -s)/$(uname -m)
case $host in
    Linux/x86_64) target=x86_64-unknown-linux-gnu ;;
    Darwin/arm64) target=aarch64-apple-darwin ;;
    *) die "unsupported platform $host (supported: Linux/x86_64, Darwin/arm64)" ;;
esac
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
    die "sha256sum or shasum is required to verify the bundle"

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
for f in taintlock BUNDLE-INFO SHA256SUMS; do
    { [ -f "$here/$f" ] && [ ! -L "$here/$f" ]; } ||
        die "incomplete bundle: $f is missing or not a regular file; nothing was installed"
done
check_sums || die "SHA-256 verification failed; nothing was installed"
new_sha=$(sha_of "$here/taintlock")
grep -qxF "$new_sha  taintlock" "$here/SHA256SUMS" ||
    die "SHA256SUMS does not cover the taintlock binary; nothing was installed"
built_for=$(field "$here/BUNDLE-INFO" target)
[ "$built_for" = "$target" ] ||
    die "this bundle is for $built_for, but this host is $host; nothing was installed"
if [ -n "$expected" ] && [ "$expected" != "$new_sha" ]; then
    die "binary digest differs from --expect-binary-sha256; nothing was installed"
fi

if [ -z "$prefix" ]; then
    [ -n "${HOME:-}" ] || die "HOME is unset; pass --prefix DIR"
    prefix=$HOME/.local
fi
case $prefix in
    /*) ;;
    *) prefix=$(pwd -P)/$prefix ;;
esac
[ -d "$(dirname -- "$prefix")" ] || die "parent directory of $prefix does not exist"

bin_dir=$prefix/bin
state_dir=$prefix/share/taintlock
dest=$bin_dir/taintlock
receipt=$state_dir/install-receipt
backup=$state_dir/replaced-taintlock

if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    { [ -f "$receipt" ] && [ ! -L "$receipt" ]; } || die "$receipt is not a regular file"
    [ "$(field "$receipt" format)" = "taintlock-install-receipt-v1" ] ||
        die "$receipt is not a receipt this installer understands"
fi

# Decide whether anything already at the destination belongs to us.
replace_unrelated=0
if [ -e "$dest" ] || [ -L "$dest" ]; then
    [ ! -d "$dest" ] || die "$dest is a directory"
    ours=0
    if [ -f "$dest" ] && [ ! -L "$dest" ]; then
        old_sha=$(sha_of "$dest")
        [ "$old_sha" != "$new_sha" ] || ours=1
        if [ -f "$receipt" ] && [ "$(field "$receipt" binary_sha256)" = "$old_sha" ]; then
            ours=1
        fi
    fi
    if [ "$ours" -eq 0 ]; then
        [ "$force" -eq 1 ] ||
            die "$dest exists and was not installed by this installer; use --force to replace it"
        { [ ! -e "$backup" ] && [ ! -L "$backup" ]; } ||
            die "$backup already holds an earlier replaced file; move it away first"
        replace_unrelated=1
    fi
fi

# Create directories one at a time so uninstall removes only those we created.
created=
if [ -f "$receipt" ]; then
    created=$(field "$receipt" created_dirs)
fi
stage=
receipt_tmp=
moved=0
finished=0
new_prefix=0
new_bin=0
new_share=0
new_state=0
make_dir() { # make_dir PATH LABEL
    if [ ! -d "$1" ]; then
        mkdir -- "$1" || die "could not create $1"
        created="$created $2"
        case $2 in
            prefix) new_prefix=1 ;;
            bin) new_bin=1 ;;
            share) new_share=1 ;;
            state) new_state=1 ;;
        esac
    fi
}
# On any failure, put back a replaced file and remove what this run created.
cleanup() {
    [ -z "$stage" ] || rm -f -- "$stage"
    [ -z "$receipt_tmp" ] || rm -f -- "$receipt_tmp"
    [ "$finished" -eq 0 ] || return 0
    if [ "$moved" -eq 1 ]; then
        mv -f -- "$backup" "$dest"
    fi
    [ "$new_state" -eq 0 ] || rmdir -- "$state_dir" 2>/dev/null || true
    [ "$new_share" -eq 0 ] || rmdir -- "$prefix/share" 2>/dev/null || true
    [ "$new_bin" -eq 0 ] || rmdir -- "$bin_dir" 2>/dev/null || true
    [ "$new_prefix" -eq 0 ] || rmdir -- "$prefix" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

make_dir "$prefix" prefix
make_dir "$bin_dir" bin
make_dir "$prefix/share" share
make_dir "$state_dir" state

# Stage beside the destination, prove it runs on this host, then rename into place.
stage=$(mktemp "$bin_dir/.taintlock-install.XXXXXX")
cp -- "$here/taintlock" "$stage"
chmod 755 "$stage"
[ "$(sha_of "$stage")" = "$new_sha" ] || die "staged copy does not match; nothing was installed"
case $target in
    *-linux-gnu) needs="glibc $(field "$here/BUNDLE-INFO" glibc_floor) or newer" ;;
    *) needs="macOS $(field "$here/BUNDLE-INFO" macos_minos) or newer, and macOS may block an \
unsigned file that was downloaded with a browser" ;;
esac
version=$("$stage" --version) || die "the binary does not run here (this bundle needs $needs)"
[ "$version" = "taintlock $(field "$here/BUNDLE-INFO" cargo_version)" ] ||
    die "unexpected version output: $version"

receipt_tmp=$(mktemp "$state_dir/.install-receipt.XXXXXX")
cat >"$receipt_tmp" <<RECEIPT
format=taintlock-install-receipt-v1
binary_sha256=$new_sha
version_output=$version
candidate_id=$(field "$here/BUNDLE-INFO" candidate_id)
source_commit=$(field "$here/BUNDLE-INFO" source_commit)
signed=no
created_dirs=$created
RECEIPT

if [ "$replace_unrelated" -eq 1 ]; then
    mv -- "$dest" "$backup"
    moved=1
fi
mv -f -- "$stage" "$dest"
stage=
mv -f -- "$receipt_tmp" "$receipt"
receipt_tmp=
finished=1

printf 'Installed %s (UNSIGNED preview) to %s\n' "$version" "$dest"
printf 'SHA-256 %s\n' "$new_sha"
printf 'Receipt: %s\n' "$receipt"
case ":${PATH:-}:" in
    *":$bin_dir:"*) ;;
    *) printf 'Note: %s is not on PATH. Your shell files were not changed.\n' "$bin_dir" ;;
esac
