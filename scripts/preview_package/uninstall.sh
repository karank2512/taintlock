#!/bin/sh
# Remove an UNSIGNED TaintLock preview installed by install.sh.
#
# Removes only $PREFIX/bin/taintlock, its receipt, and empty directories the installer
# created. Restores a binary replaced with --force. Policies, audit logs, pending stores
# and all other user files are left alone.
set -eu
LC_ALL=C
export LC_ALL

usage() {
    cat <<'USAGE'
Usage: ./uninstall.sh [--prefix DIR] [--force]

  --prefix DIR   Prefix used at install time (default: $PREFIX, else $HOME/.local)
  --force        Remove the binary even if it changed since installation
USAGE
}
die() {
    printf 'uninstall.sh: %s\n' "$1" >&2
    exit 1
}
field() {
    sed -n "s/^$2=//p" "$1" | head -n 1
}

prefix=${PREFIX:-}
force=0
while [ $# -gt 0 ]; do
    case $1 in
        --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; prefix=$2; shift 2 ;;
        --force) force=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done
if [ -z "$prefix" ]; then
    [ -n "${HOME:-}" ] || die "HOME is unset; pass --prefix DIR"
    prefix=$HOME/.local
fi
case $prefix in
    /*) ;;
    *) prefix=$(pwd -P)/$prefix ;;
esac

state_dir=$prefix/share/taintlock
dest=$prefix/bin/taintlock
receipt=$state_dir/install-receipt
backup=$state_dir/replaced-taintlock

{ [ -f "$receipt" ] && [ ! -L "$receipt" ]; } ||
    die "no install receipt at $receipt; nothing was removed"
[ "$(field "$receipt" format)" = "taintlock-install-receipt-v1" ] ||
    die "unrecognised receipt at $receipt; nothing was removed"

if [ -e "$dest" ] || [ -L "$dest" ]; then
    [ ! -d "$dest" ] || die "$dest is a directory; nothing was removed"
    if [ "$force" -eq 0 ]; then
        { [ -f "$dest" ] && [ ! -L "$dest" ]; } ||
            die "$dest is no longer the installed file; use --force to remove it"
        if command -v sha256sum >/dev/null 2>&1; then
            line=$(sha256sum <"$dest")
        else
            line=$(shasum -a 256 <"$dest") # macOS
        fi || die "could not hash $dest; nothing was removed"
        [ "${line%% *}" = "$(field "$receipt" binary_sha256)" ] ||
            die "$dest changed since installation; use --force to remove it"
    fi
    rm -f -- "$dest"
fi

created=" $(field "$receipt" created_dirs) "
restored=0
if [ -e "$backup" ] || [ -L "$backup" ]; then
    mv -- "$backup" "$dest"
    restored=1
fi
rm -f -- "$receipt"

# Only directories the installer created, and only when empty.
remove_dir() { # remove_dir LABEL PATH
    case $created in
        *" $1 "*) rmdir -- "$2" 2>/dev/null || true ;;
    esac
}
remove_dir state "$state_dir"
remove_dir share "$prefix/share"
remove_dir bin "$prefix/bin"
remove_dir prefix "$prefix"

{ [ ! -e "$receipt" ] && [ ! -L "$receipt" ]; } || die "receipt still present at $receipt"
if [ "$restored" -eq 1 ]; then
    printf 'Removed the TaintLock preview and restored the earlier %s\n' "$dest"
else
    { [ ! -e "$dest" ] && [ ! -L "$dest" ]; } || die "binary still present at $dest"
    printf 'Removed %s and its receipt. Other files were not changed.\n' "$dest"
fi
