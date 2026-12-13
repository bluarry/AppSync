#!/usr/bin/env bash
# Re-package AppSync Unified 116.0 (upstream binaries, the ones that install
# reliably) plus asu_trustd, so fakesigned apps also launch after installing.
set -euo pipefail

B=/home/dev/theos/toolchain/linux/iphone/bin
SDK="$(ls -d /home/dev/theos/sdks/iPhoneOS*.sdk | sort -V | tail -n1)"
WORK=/tmp/appsync-repack2
OUT=/mnt/d/workspace/tmp/ai.akemi.appsyncunified_116.0.1_iphoneos-arm64.deb

rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"
dpkg-deb -R /mnt/d/workspace/tmp/appsync-1160.deb root

"$B/clang" -target arm64-apple-ios15.0 -isysroot "$SDK" -O2 \
	/mnt/d/workspace/github/AppSync-bluarry/asu_trustd/asu_trustd.c -o /tmp/asu_trustd.new
chmod 755 /tmp/asu_trustd.new
mkdir -p root/var/jb/usr/bin root/var/jb/Library/LaunchDaemons
install -m 755 /tmp/asu_trustd.new root/var/jb/usr/bin/asu_trustd

cat > root/var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist <<'PLIST'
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
chmod 644 root/var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist

sed -i 's/^Version: .*/Version: 116.0.1/' root/DEBIAN/control

cat > root/DEBIAN/postinst <<'POST'
#!/bin/sh
# Start the payload trust-cache daemon. Everything is best effort: a failure
# here must never break the package installation itself.
set +e
BIN=/var/jb/usr/bin/asu_trustd
LDID=/var/jb/usr/bin/ldid
JBCTL=/var/jb/usr/bin/jbctl
PL=/var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist

chmod 755 "$BIN" 2>/dev/null
if [ -x "$LDID" ]; then "$LDID" -S "$BIN" >/dev/null 2>&1; fi
if [ -x "$LDID" ] && [ -x "$JBCTL" ]; then
	h=$("$LDID" -h "$BIN" 2>/dev/null | sed -n 's/^CDHash=//p' | head -1)
	if [ -n "$h" ]; then "$JBCTL" trustcache add "$h" >/dev/null 2>&1; fi
fi
launchctl bootout user/501/ai.akemi.asu_trustd >/dev/null 2>&1
launchctl load -w "$PL" >/dev/null 2>&1
exit 0
POST
chmod 755 root/DEBIAN/postinst

cat > root/DEBIAN/prerm <<'PRERM'
#!/bin/sh
set +e
launchctl bootout user/501/ai.akemi.asu_trustd >/dev/null 2>&1
launchctl unload /var/jb/Library/LaunchDaemons/ai.akemi.asu_trustd.plist >/dev/null 2>&1
exit 0
PRERM
chmod 755 root/DEBIAN/prerm

dpkg-deb -b root "$OUT" >/dev/null 2>&1 || dpkg-deb -b root "$OUT"
echo "built: $OUT"
dpkg-deb -I "$OUT" | grep -E 'Package|Version|Architecture'
