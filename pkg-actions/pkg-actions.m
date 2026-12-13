#import <CoreFoundation/CFUserNotification.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <rootless.h>

#include <spawn.h>
#include <sys/stat.h>
#include <version.h>

#ifdef DEBUG
	#define LOG(LogContents, ...) NSLog((@"[AppSync Unified] [pkg-actions] [%s] [L%d] " LogContents), __FUNCTION__, __LINE__, ##__VA_ARGS__)
#else
	#define LOG(...)
#endif

#define DPKG_PATH ROOT_PATH("/var/lib/dpkg/info/ai.akemi.appsyncunified.list")

#define ASU_TRUSTD_PLIST ROOT_PATH("/Library/LaunchDaemons/ai.akemi.asu_trustd.plist")
#define ASU_TRUSTD_BINARY ROOT_PATH("/usr/bin/asu_trustd")
#define ASU_SIGND_LABEL "ai.akemi.asu_sign"
#define ASU_SIGND_PLIST ROOT_PATH("/Library/LaunchDaemons/ai.akemi.asu_sign.plist")
#define ASU_SIGND_BINARY ROOT_PATH("/usr/bin/asu_signd")

#define L_LAUNCHDAEMON_PATH "/Library/LaunchDaemons"
#define SL_LAUNCHDAEMON_PATH "/System" L_LAUNCHDAEMON_PATH

// NOTE: ROOT_PATH() must always be given the complete path in one string
// literal. Modern rootless.h implementations expand it to a function call
// (libroot's JBROOT_PATH_CSTRING), so concatenating a suffix onto the result
// ("ROOT_PATH(dir) \"/file.plist\"") is no longer valid C.
#define INSTALLD_PLIST_PATH_L ROOT_PATH("/Library/LaunchDaemons/com.apple.mobile.installd.plist")
#define INSTALLD_PLIST_PATH_SL SL_LAUNCHDAEMON_PATH "/com.apple.mobile.installd.plist"

#define ASU_INJECT_PLIST_PATH ROOT_PATH("/Library/LaunchDaemons/ai.akemi.asu_inject.plist")
#define ASU_INJECT_PLIST_PATH_OLD ROOT_PATH("/Library/LaunchDaemons/net.angelxwind.asu_inject.plist")

typedef struct __CFUserNotification *CFUserNotificationRef;
FOUNDATION_EXTERN CFUserNotificationRef CFUserNotificationCreate(CFAllocatorRef allocator, CFTimeInterval timeout, CFOptionFlags flags, SInt32 *error, CFDictionaryRef dictionary);
FOUNDATION_EXTERN SInt32 CFUserNotificationReceiveResponse(CFUserNotificationRef userNotification, CFTimeInterval timeout, CFOptionFlags *responseFlags);

static int run_posix_spawn(const char *args[]) {
	pid_t pid;
	int status;
	posix_spawn(&pid, args[0], NULL, NULL, (char* const*)args, NULL);
	waitpid(pid, &status, 0);
	return status;
}

static const char *determine_launchctl_path() {
	// launchctl is shipped as part of the jailbreak bootstrap, not iOS itself.
	// Some jailbreak bootstraps put launchctl inside /sbin instead of /bin for some reason, which is where it normally resides (at least on macOS).
	if (access(ROOT_PATH("/bin/launchctl"), X_OK) == -1) {
		return ROOT_PATH("/sbin/launchctl");
	}
	return ROOT_PATH("/bin/launchctl");
}

#ifdef POSTINST
// Launchd job for the cdhash registrar. Written here (not shipped as a layout
// file) so its ProgramArguments are correct for both package layouts.
static void write_trustd_plist(void) {
	NSString *plistPath = [NSString stringWithUTF8String:ASU_TRUSTD_PLIST];
	NSString *binaryPath = [NSString stringWithUTF8String:ASU_TRUSTD_BINARY];
	if (plistPath == nil || binaryPath == nil) {
		return;
	}
	NSDictionary *job = @{
		@"Label": @"ai.akemi.asu_trustd",
		@"ProgramArguments": @[ binaryPath ],
		@"RunAtLoad": @YES,
		@"KeepAlive": @YES,
		@"ThrottleInterval": @15,
	};
	if ([job writeToFile:plistPath atomically:YES]) {
		chmod(ASU_TRUSTD_PLIST, 0644);
		printf("Wrote %s\n", ASU_TRUSTD_PLIST);
	}
}
#endif
#ifdef POSTINST
// Installs the launchd job for the payload-signing daemon. It is written here
// rather than shipped as a layout file so the paths are right for both the
// rootful and the rootless package layout.
static void write_signd_plist(void) {
	NSString *plistPath = [NSString stringWithUTF8String:ASU_SIGND_PLIST];
	NSString *binaryPath = [NSString stringWithUTF8String:ASU_SIGND_BINARY];
	if (plistPath == nil || binaryPath == nil) {
		printf("Could not resolve the asu_sign paths.\n");
		return;
	}

	NSDictionary *job = @{
		@"Label": @"ai.akemi.asu_sign",
		@"ProgramArguments": @[ binaryPath ],
		@"RunAtLoad": @YES,
		@"KeepAlive": @YES,
		@"ThrottleInterval": @15,
	};

	if ([job writeToFile:plistPath atomically:YES]) {
		chmod(ASU_SIGND_PLIST, 0644);
		printf("Wrote %s\n", ASU_SIGND_PLIST);
	} else {
		printf("Could not write %s\n", ASU_SIGND_PLIST);
	}
}

#endif
 int run_launchctl(const char *path, const char *cmd, bool is_installd) {
	LOG("run_launchctl() %s %s\n", cmd, path);
	const char *args[] = { determine_launchctl_path(), cmd, path, NULL };
	return run_posix_spawn(args);
}

int main(int argc, const char **argv) {
	@autoreleasepool {
		#ifdef POSTINST
			LOG("Running postinst…\n");
		#else
			LOG("Running prerm…\n");
		#endif
		printf("AppSync Unified\n");
		printf("Copyright (C) 2014-2024 Karen/あけみ\n");
		printf("** PLEASE DO NOT USE APPSYNC UNIFIED FOR PIRACY **\n");
		if (access(DPKG_PATH, F_OK) == -1) {
			printf("You seem to have installed AppSync Unified from an APT repository that is not cydia.akemi.ai.\n");
			printf("Please make sure that you download AppSync Unified from the official repository to ensure proper operation.\n");
		}
		if (geteuid() != 0) {
			printf("FATAL: This binary must be run as root. (… Actually, how are you even using dpkg without being root?)\n");
			return 1;
		}

		if ((kCFCoreFoundationVersionNumber >= kCFCoreFoundationVersionNumber_iOS_8_0) && (kCFCoreFoundationVersionNumber < kCFCoreFoundationVersionNumber_iOS_10_0)) {
			#ifdef POSTINST
				if (access(INSTALLD_PLIST_PATH_L, F_OK) == -1) {
					// NOTE: I thought about removing the symlinked installd plist in the prerm, but decided against it as such an operation has a non-zero chance of somehow going horribly wrong in some kind of edge case.
					printf("This device appears to be running iOS 8 or 9. Creating a symbolic link to the installd LaunchDaemon…\n");
					symlink(INSTALLD_PLIST_PATH_SL, INSTALLD_PLIST_PATH_L);
				}
			#endif
			printf("Unloading and stopping the symlinked installd LaunchDaemon…\n");
			run_launchctl(INSTALLD_PLIST_PATH_L, "unload", true);
			printf("Reloading and starting the symlinked installd LaunchDaemon…\n");
			run_launchctl(INSTALLD_PLIST_PATH_L, "load", true);
		}

		printf("Unloading and stopping the installd LaunchDaemon…\n");
		run_launchctl(INSTALLD_PLIST_PATH_SL, "unload", true);
		printf("Reloading and starting the installd LaunchDaemon…\n");
		run_launchctl(INSTALLD_PLIST_PATH_SL, "load", true);

		if (access(ASU_INJECT_PLIST_PATH_OLD, F_OK) != -1) {
			// This case should never happen, but I'm adding this check here just in case someone somehow has their system in such a weird state.
			printf("Found an old version of the asu_inject LaunchDaemon, unloading and removing it…\n");
			run_launchctl(ASU_INJECT_PLIST_PATH_OLD, "unload", false);
			unlink(ASU_INJECT_PLIST_PATH_OLD);
		}

		#ifdef __LP64__
			printf("Removing the asu_inject LaunchDaemon, as it's not required on this system.\n");
			unlink(ASU_INJECT_PLIST_PATH);
		#else
			if ((kCFCoreFoundationVersionNumber >= kCFCoreFoundationVersionNumber_iOS_9_3) && (kCFCoreFoundationVersionNumber < kCFCoreFoundationVersionNumber_iOS_10_0)) {
				printf("This device is /probably/ running the Phœnix jailbreak (detected iOS 9.3.x and a 32-bit CPU architecture).\n");
				printf("Due to a bug in Phœnix, the asu_inject LaunchDaemon (which launches /usr/bin/asu_inject once upon boot) is required in order to properly inject AppSync Unified into installd.\n");
				// This path lookup does not need to be rootless-aware for obvious reasons, but we might as well do this just in case someone decides to release a rootless jailbreak for older iOS versions (… whyever anyone would ever want to do that).
				if (access(ROOT_PATH("/usr/bin/cynject"), X_OK) != -1) {
					printf("Found an executable copy of cynject on this device!\n");
					chown(ASU_INJECT_PLIST_PATH, 0, 0);
					chmod(ASU_INJECT_PLIST_PATH, 0644);
					printf("Unloading and stopping the asu_inject LaunchDaemon…\n");
					run_launchctl(ASU_INJECT_PLIST_PATH, "unload", false);
					#ifdef POSTINST
						printf("Reloading and starting the asu_inject LaunchDaemon…\n");
						run_launchctl(ASU_INJECT_PLIST_PATH, "load", false);
					#endif
				} else {
					// Just in case.
					printf("Unable to find an executable copy of cynject on this device.\n");
					printf("Removing the asu_inject LaunchDaemon…\n");
					unlink(ASU_INJECT_PLIST_PATH);
				}
			}
		#endif

		#ifdef POSTINST
			// cdhash registrar: makes installed fakesigned apps launchable.
			write_trustd_plist();
			printf("Loading the asu_trustd LaunchDaemon…\n");
			run_launchctl(ASU_TRUSTD_PLIST, "unload", false);
			run_launchctl(ASU_TRUSTD_PLIST, "load", false);

			// The payload-signing daemon is not loaded for now. A job started by
			// dpkg's postinst always lands in the mobile user domain, and such a
			// job may not write into app containers (copying a signed image back
			// fails with EPERM); doing the signing inside installd instead crashed
			// that daemon. The tooling ships, but stays out of launchd.
			write_signd_plist();
			printf("Unloading any previous asu_sign LaunchDaemon…\n");
			run_launchctl(ASU_SIGND_PLIST, "unload", false);

			char userDomain[64];
			snprintf(userDomain, sizeof(userDomain), "user/%u/ai.akemi.asu_sign", (unsigned) getuid());
			run_launchctl(userDomain, "bootout", false);
		#else
			printf("Unloading the asu_trustd LaunchDaemon…\n");
			run_launchctl(ASU_TRUSTD_PLIST, "unload", false);
			unlink(ASU_TRUSTD_PLIST);
			printf("Unloading the asu_sign LaunchDaemon…\n");
			run_launchctl(ASU_SIGND_PLIST, "unload", false);
			unlink(ASU_SIGND_PLIST);
		#endif

		printf("****** AppSync Unified installation complete! ******\n");

		#ifdef POSTINST
			// The CFUserNotification will only be shown if:
			//     ・The user is installing AppSync Unified using an APT frontend that supports the CYDIA environment variable (Cydia, Zebra, Sileo, etc.)
			//     ・The file /ai.akemi.appsyncunified.no-postinst-notification does not exist in the rootFS or the rootless prefix path.
			//         ※ This was originally used for KarenTools automated testing, but you can still use it to permanently silence the notification when using APT frontends.
			if (getenv("CYDIA") != NULL && access(ROOT_PATH("/ai.akemi.appsyncunified.no-postinst-notification"), F_OK) == -1) {
				// TODO: For some reason, this notification doesn't appear on my iOS 10 device. It's a minor bug though, so I'll allow it for now.
				// … Even if that makes my perfectionist self scream in intense, agonising pain (🍍˃̶͈̀ロ˂̶͈́)੭ꠥ⁾⁾

				// Construct the notification
				CFUserNotificationRef postinstNotification = CFUserNotificationCreate(kCFAllocatorDefault, 0, 0, NULL, (__bridge CFDictionaryRef)[[NSDictionary alloc] initWithObjectsAndKeys:
					[NSString stringWithFormat:@"%@ %@", (kCFCoreFoundationVersionNumber >= kCFCoreFoundationVersionNumber_iOS_6_0) ? @"⚠️" : @"⚠", @"IMPORTANT NOTE 🍍"], @"AlertHeader",
					@"If AppSync Unified is not working after installation, please reboot your device or perform a userspace reboot (launchctl reboot userspace, ldrestart, etc.) to activate it. You will only need to do this ONCE.", @"AlertMessage",
					@"Okay, I understand! (🍍•̀ω•́)୨✨", @"DefaultButtonTitle", nil]);

				// Display the notification using CFUserNotificationCreateRunLoopSource so we don't block the main thread
				CFUserNotificationCreateRunLoopSource(kCFAllocatorDefault, postinstNotification, NULL, 0);
			}
			printf("※ IMPORTANT NOTE: If AppSync Unified is not working after installation, please reboot your device or perform a userspace reboot (launchctl reboot userspace, ldrestart, etc.) to activate it. You will only need to do this ONCE.\n");
		#endif
	}
	return 0;
}
