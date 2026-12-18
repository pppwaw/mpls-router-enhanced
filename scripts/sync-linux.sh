#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

linux=$(cd "${1:?Pass the Linux fork checkout}" && pwd)
cd "$(dirname "$0")/.."
old=$(awk 'NR == 1 {print $3}' tests/shared.sha256)
new=$(git -C "$linux" rev-parse --verify HEAD)
set -- mpls_forward.c mpls_policy.c mpls_error.c mpls_iptunnel.c

if ! git diff --quiet HEAD -- src tests/shared.sha256 ||
   ! git -C "$linux" diff --quiet HEAD -- net/mpls; then
	echo "Commit pending MPLS changes before syncing" >&2
	exit 1
fi
(cd src && sha256sum -c ../tests/shared.sha256)

# Resolve both adapted files before touching the DKMS checkout.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for file in "$@" af_mpls.c internal.h; do
	git -C "$linux" show "$new:net/mpls/$file" >"$tmp/$file"
done
for file in af_mpls.c internal.h; do
	git -C "$linux" show "$old:net/mpls/$file" >"$tmp/base"
	if ! git merge-file "$tmp/$file" "$tmp/base" "src/$file"; then
		echo "Cannot merge $file cleanly. Review $old..$new in Linux." >&2
		exit 1
	fi
done
(
	cd "$tmp"
	echo "# pppwaw/linux $new net/mpls"
	sha256sum "$@"
) >"$tmp/shared.sha256"
cp "$tmp"/*.c "$tmp/internal.h" src/
cp "$tmp/shared.sha256" tests/
sh tests/build.sh "$linux"
