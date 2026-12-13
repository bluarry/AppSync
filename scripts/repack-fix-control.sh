#!/usr/bin/env bash
set -euo pipefail
cd /tmp/appsync-repack2
if ! grep -q 'ai.akemi.asu-trustd' root/DEBIAN/control; then
	sed -i 's|^Replaces: \(.*\)$|Replaces: \1, ai.akemi.asu-trustd|' root/DEBIAN/control
fi
grep -E '^Replaces:' root/DEBIAN/control
dpkg-deb -b root /mnt/d/workspace/tmp/ai.akemi.appsyncunified_116.0.1_iphoneos-arm64.deb >/dev/null 2>&1
ls -l /mnt/d/workspace/tmp/ai.akemi.appsyncunified_116.0.1_iphoneos-arm64.deb
dpkg-deb -I /mnt/d/workspace/tmp/ai.akemi.appsyncunified_116.0.1_iphoneos-arm64.deb 2>/dev/null | grep -E 'Replaces|Version'
