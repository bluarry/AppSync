#!/usr/bin/env bash
#
# Install (or reuse) Theos on a CI runner so scripts/build-debs.sh can run.
#
# Usage: scripts/ci-setup-theos.sh
#
# Keeps everything in $HOME/theos so the workflow can cache it between runs.
# On GitHub Actions it exports THEOS/THEOS_BIN via $GITHUB_ENV and $GITHUB_PATH.

set -euo pipefail

THEOS_DIR="${THEOS_DIR:-${HOME}/theos}"
GITHUB_ENV_FILE="${GITHUB_ENV:-/dev/null}"
GITHUB_PATH_FILE="${GITHUB_PATH:-/dev/null}"

install_theos() {
	if [[ -f "${THEOS_DIR}/makefiles/common.mk" ]]; then
		echo "==> reusing the existing Theos installation at ${THEOS_DIR}"
		return
	fi

	echo "==> running the official Theos installer"
	bash -c "$(curl -fsSL https://raw.githubusercontent.com/theos/theos/master/bin/install-theos)" \
		|| echo "::warning::the Theos installer reported an error; verifying the result below"
}

ensure_sdk() {
	if compgen -G "${THEOS_DIR}/sdks/*.sdk" > /dev/null; then
		echo "==> iOS SDK present in ${THEOS_DIR}/sdks"
		return
	fi

	# The bundled installer resolves the SDK through api.github.com, which is
	# rate limited on shared runner IPs. Read the release page instead, which
	# needs no API token.
	echo "==> no iOS SDK found; fetching the latest patched SDK from theos/sdks"
	local tag asset
	tag="$(curl -sI https://github.com/theos/sdks/releases/latest | tr -d '\r' | awk -F'/tag/' '/^[Ll]ocation:/ { print $2; exit }')"
	if [[ -z "${tag}" ]]; then
		echo "error: could not resolve the latest theos/sdks release" >&2
		return 1
	fi

	asset="$(curl -s "https://github.com/theos/sdks/releases/expanded_assets/${tag}" \
		| grep -oE '/theos/sdks/releases/download/[^"]*iPhoneOS[^"]*\.sdk[^"]*' \
		| sort -V | tail -n1)"
	if [[ -z "${asset}" ]]; then
		echo "error: could not find an iPhoneOS SDK asset in release ${tag}" >&2
		return 1
	fi

	mkdir -p "${THEOS_DIR}/sdks"
	echo "==> downloading https://github.com${asset}"
	curl -sSL "https://github.com${asset}" | tar -xJ -C "${THEOS_DIR}/sdks/"
}

install_theos

# Theos master regressed in makefiles/targets/_common/iphone.mk: the two
# "LEGACYFLAGS := …" assignments are indented with a tab. Once an earlier
# "before-*-all::" rule has been defined, make treats those tab-indented lines
# as additional recipe lines, so any build whose deployment target is below
# iOS 9.0 dies with "/bin/bash: LEGACYFLAGS: command not found".
# De-indenting just those assignments is enough, and is a no-op once upstream
# fixes the indentation.
patch_theos_legacyflags() {
	local target="${THEOS_DIR}/makefiles/targets/_common/iphone.mk"
	local tab
	tab="$(printf '\t')"

	if [[ ! -f "${target}" ]]; then
		return
	fi

	if grep -q "${tab}LEGACYFLAGS :=" "${target}"; then
		echo "==> de-indenting the tab-aligned LEGACYFLAGS assignments in iphone.mk"
		sed -e "s/^${tab}LEGACYFLAGS :=/LEGACYFLAGS :=/" "${target}" > "${target}.tmp"
		mv "${target}.tmp" "${target}"
	fi
}

patch_theos_legacyflags

if [[ ! -f "${THEOS_DIR}/makefiles/common.mk" ]]; then
	echo "error: Theos is not installed at ${THEOS_DIR}" >&2
	exit 1
fi

ensure_sdk

echo "==> Theos is ready:"
ls -d "${THEOS_DIR}"/sdks/*.sdk
make --version | head -n1

echo "THEOS=${THEOS_DIR}" >> "${GITHUB_ENV_FILE}"
echo "${THEOS_DIR}/bin" >> "${GITHUB_PATH_FILE}"
