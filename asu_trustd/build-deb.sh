#!/usr/bin/env bash
set -euo pipefail
B=/home/dev/theos/toolchain/linux/iphone/bin
SDK="$(ls -d /home/dev/theos/sdks/iPhoneOS*.sdk | sort -V | tail -n1)"

"$B/clang" -target arm64-apple-ios15.0 -isysroot "$SDK" -O2 \
	/mnt/d/workspace/tmp/asu_trustd.c -o /tmp/asu_trustd
chmod 755 /tmp/asu_trustd

# package it
root=/tmp/asu-trustd-pkg
rm -rf "$root"
mkdir -p "$root/DEBIAN" "$root/var/jb/usr/bin" "$root/var/jb/Library/LaunchDaemons"

cp /tmp/asu_trustd "$root/var/jb/usr/bin/asu_trustd"
chmod 755 "$root/var/jb/usr/bin/asu_trustd"

cat > "$root/var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>ai.akemi.asu_trustd</string>
	<key>ProgramArguments</key>
	<array>
		<string>/var/jb/usr/bin/asu_trustd</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>15</integer>
</dict>
</plist>
PLIST
chmod 644 "$root/var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist"

cat > "$root/DEBIAN/control" <<'CTRL'
Package: ai.akemi.asu-trustd
Name: AppSync Trust Cache Daemon
Version: 1.0
Architecture: iphoneos-arm64
Description: Registers the cdhash of ad-hoc/unsigned installed apps so they can launch.
Maintainer: local
Section: Tweaks
CTRL

cat > "$root/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
PL=/var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist
launchctl bootout user/501/ai.akemi.asu_trustd 2>/dev/null || true
launchctl bootstrap system "$PL" 2>/dev/null || launchctl load -w "$PL" 2>/dev/null || true
launchctl kickstart -k system/ai.akemi.asu_trustd 2>/dev/null || true
exit 0
POST
chmod 755 "$root/DEBIAN/postinst"

dpkg-deb -b "$root" /mnt/d/workspace/tmp/asu-trustd_1.0_iphoneos-arm64.deb >/dev/null
ls -l /mnt/d/workspace/tmp/asu-trustd_1.0_iphoneos-arm64.deb
