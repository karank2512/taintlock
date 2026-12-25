#!/bin/sh
# User-local installer for an UNSIGNED TaintLock preview bundle (Linux x86_64).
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
    _line=$(sha256sum <"$1") || die "could not hash $1"
    printf '%s\n' "${_line%% *}"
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

[ "$(uname -s)/$(uname -m)" = "Linux/x86_64" ] || die "this bundle supports Linux x86_64 only"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required to verify the bundle"

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
for f in taintlock BUNDLE-INFO SHA256SUMS; do
    [ -f "$here/$f" ] || die "incomplete bundle: $f is missing"
done
(cd "$here" && sha256sum --check --strict --quiet SHA256SUMS) ||
    die "SHA-256 verification failed; nothing was installed"
new_sha=$(sha_of "$here/taintlock")
grep -qxF "$new_sha  taintlock" "$here/SHA256SUMS" ||
    die "SHA256SUMS does not cover the taintlock binary; nothing was installed"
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
version=$("$stage" --version) ||
    die "the binary does not run here (this bundle needs glibc $(field "$here/BUNDLE-INFO" glibc_floor) or newer)"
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
