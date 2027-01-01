#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Isolated dpkg upgrade fixture; do not touch the running system's dpkg database.
set -euo pipefail
(($# == 1 && EUID == 0)) || {
  echo 'usage: sudo check-documentation-upgrade.sh PACKAGE' >&2; exit 2;
}
package=$(realpath -- "$1")
root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# Resolve the checkout root explicitly if the CI runner executes via a wrapper.
if [[ ! -f "$root/standalone/config.json" ]]; then
  checkout=$(git rev-parse --show-toplevel 2>/dev/null || :)
  if [[ -f "$checkout/standalone/config.json" ]]; then root=$checkout; fi
fi
[[ -f "$root/standalone/config.json" ]] || {
  echo "Filesystem source configuration missing: script=${BASH_SOURCE[0]} root=$root cwd=$PWD" >&2
  exit 1
}
. "$root/standalone/identity.sh"
repo=$repository
[[ "$repo" =~ ^Filesystem-[A-Za-z0-9]+$ && "$module" =~ ^[A-Z0-9]+\.so$ &&
   "$pdf" =~ ^docs/[A-Za-z0-9]+\.pdf$ ]] || exit 1
name="${repo,,}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
old="$work/old"; system="$work/system"
mkdir -p "$old/DEBIAN" "$old/System/Filesystems" \
  "$old/System/Resources/Documentation/$repo"
printf 'Package: %s\nVersion: 0.0.0\nArchitecture: amd64\nMaintainer: Fixture <fixture@example.invalid>\nDescription: isolated old documentation layout\n' "$name" > "$old/DEBIAN/control"
printf 'old filesystem module' > "$old/System/Filesystems/$module"
printf '%%PDF-1.4 old manual\n' > "$old/System/Resources/Documentation/$repo/${pdf##*/}"
dpkg-deb --root-owner-group --build "$old" "$work/old.deb" >/dev/null
dpkg --root "$system" --unpack "$work/old.deb" >/dev/null
personal="$system/System/Resources/Documentation/Personal.pdf"
printf 'personal document' > "$personal"
dpkg --root "$system" --unpack "$package" >/dev/null
flat="$system/System/Resources/Manuals/Filesystems/UFS2.pdf"
[[ -f "$flat" && "$(head -c 5 "$flat")" == '%PDF-' &&
   -f "$system/System/Libraries/Filesystems/UFS2.so" && ! -e "$system/System/Filesystems/$module" &&
   ! -e "$system/System/Resources/Documentation/$repo" &&
   "$(cat "$personal")" == 'personal document' ]] || {
  echo 'Nested-to-flat upgrade or personal manual preservation failed' >&2; exit 1;
}
owner=$(dpkg-query --admindir "$system/var/lib/dpkg" --search "/System/Resources/Manuals/Filesystems/UFS2.pdf")
[[ "$owner" == "$name: /System/Resources/Manuals/Filesystems/UFS2.pdf" ]] || {
  echo 'Flat manual ownership mismatch' >&2; exit 1;
}
echo "$name: isolated flat manual upgrade passed"
