#!/usr/bin/env bash
#
# Build the AppSync Unified .deb packages with Theos.
#
# Usage: scripts/build-debs.sh [output-directory]
#
# Produces both package variants required by modern jailbreaks:
#   * rootless  -> iphoneos-arm64 (iOS 15+, /var/jb prefix)
#   * rootful   -> iphoneos-arm   (iOS 5+)
#
# Requires $THEOS to point at a working Theos installation, and must be run
# from (or anywhere inside) the repository checkout.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ -z "${THEOS:-}" || ! -f "${THEOS}/makefiles/common.mk" ]]; then
	echo "error: \$THEOS is not set to a Theos installation (current: '${THEOS:-}')" >&2
	echo "hint: bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/theos/theos/master/bin/install-theos)\"" >&2
	exit 1
fi

OUT_DIR="${1:-debs-out}"
VERSION="$(tr -d '\r' < control | awk -F': ' '/^Version:/ { print $2; exit }')"
if [[ -z "$VERSION" ]]; then
	echo "error: could not read the Version: field from control" >&2
	exit 1
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

collect() {
	# collect <find-pattern> <human description>
	local pattern="$1"
	local description="$2"
	local found=0
	local deb

	while IFS= read -r deb; do
		cp "$deb" "$OUT_DIR"/
		found=$((found + 1))
	done < <(find debs -maxdepth 1 -name "$pattern" -type f 2>/dev/null | sort)

	if [[ "$found" -eq 0 ]]; then
		echo "error: the build produced no $description matching debs/$pattern" >&2
		ls -la debs 2>/dev/null || true
		exit 1
	fi

	echo "    collected $found $description"
}

# Switching package schemes requires a clean build tree, so each variant gets
# its own `make clean` + build cycle.
echo "==> Building rootless package (iphoneos-arm64, iOS 15+)"
make clean
make package THEOS_PACKAGE_SCHEME=rootless FINALPACKAGE=1
collect '*iphoneos-arm64.deb' 'rootless package'

echo "==> Building rootful package (iphoneos-arm, iOS 5+)"
make clean
make package FINALPACKAGE=1
collect '*iphoneos-arm.deb' 'rootful package'

# The rootful build additionally emits the transitional "nodelete-*"
# compatibility packages defined by the package:: hook in the Makefile.
while IFS= read -r deb; do
	cp "$deb" "$OUT_DIR"/
done < <(find debs -maxdepth 1 -name 'nodelete-*.deb' -type f 2>/dev/null | sort)

echo "==> AppSync Unified $VERSION packages:"
ls -l "$OUT_DIR"
