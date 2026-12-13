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
trap 'echo "build-debs.sh: failed at line ${LINENO} (exit $?)" >&2' ERR

echo "==> build-debs.sh: ${BASH_VERSION:-unknown bash} in $(pwd) for ${OSTYPE:-unknown}"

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

# Theos resolves an SDK of "latest" to the newest SDK it can see, and on macOS
# that includes Xcode's own SDKs. Xcode 26's iOS SDK no longer carries 32-bit
# slices, so a legacy build would silently link without libSystem/libobjc/
# libc++/CoreFoundation and then fail with hundreds of undefined symbols.
# Pin the newest patched SDK from $THEOS/sdks instead — those are the ones that
# keep armv7/armv7s support.
SDK_VERSION="$(find "${THEOS}/sdks" -maxdepth 1 -name 'iPhoneOS*.sdk' -type d 2>/dev/null \
	| sed -e 's#.*/iPhoneOS##' -e 's#\.sdk$##' \
	| sort -V | tail -n1)"

if [[ -z "$SDK_VERSION" ]]; then
	echo "error: no iPhoneOS*.sdk found in ${THEOS}/sdks" >&2
	exit 1
fi

echo "==> Using the iOS ${SDK_VERSION} SDK from ${THEOS}/sdks"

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
# its own `make clean` + build cycle. TARGET is given explicitly so the SDK
# picked above is used instead of whatever "latest" would resolve to.
echo "==> Building rootless package (iphoneos-arm64, iOS 15+)"
make clean
make package THEOS_PACKAGE_SCHEME=rootless FINALPACKAGE=1 TARGET="iphone:clang:${SDK_VERSION}:15.0"
collect '*iphoneos-arm64.deb' 'rootless package'

echo "==> Building rootful package (iphoneos-arm, iOS 5+)"
make clean
make package FINALPACKAGE=1 TARGET="iphone:clang:${SDK_VERSION}:5.0"
collect '*iphoneos-arm.deb' 'rootful package'

# The rootful build additionally emits the transitional "nodelete-*"
# compatibility packages defined by the package:: hook in the Makefile.
while IFS= read -r deb; do
	cp "$deb" "$OUT_DIR"/
done < <(find debs -maxdepth 1 -name 'nodelete-*.deb' -type f 2>/dev/null | sort)

echo "==> AppSync Unified $VERSION packages:"
ls -l "$OUT_DIR"
