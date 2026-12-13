#import <Foundation/Foundation.h>
#import <rootless.h>
#import <version.h>

#import <spawn.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <unistd.h>

#import "cdhash.h"
#import "dump.h"

// Minimal Cydia Substrate header
typedef const void *MSImageRef;
MSImageRef MSGetImageByName(const char *file);
void *MSFindSymbol(MSImageRef image, const char *name);
void MSHookFunction(void *symbol, void *replace, void **result);

#define DPKG_PATH ROOT_PATH("/var/lib/dpkg/info/ai.akemi.appsyncunified.list")

// Undefine LOG here since my version of cdhash.h defined it earlier
#undef LOG
#ifdef DEBUG
	#define LOG(LogContents, ...) NSLog((@"[AppSync Unified] [dylib-installd] [%s] [L%d] " LogContents), __FUNCTION__, __LINE__, ##__VA_ARGS__)
#else
	#define LOG(...)
#endif

#define DECL_FUNC(name, ret, ...) \
	static ret (*original_ ## name)(__VA_ARGS__); \
	ret custom_ ## name(__VA_ARGS__)
#define HOOK_FUNC(name, image) do { \
	void *_ ## name = MSFindSymbol(image, "_" #name); \
	if (_ ## name == NULL) { \
		LOG(@"Failed to load symbol: " #name "."); \
		return; \
	} \
	MSHookFunction(_ ## name, (void *) custom_ ## name, (void **) &original_ ## name); \
} while(0)
#define LOAD_IMAGE(image, path) do { \
	image = MSGetImageByName(path); \
	if (image == NULL) { \
		LOG(@"Failed to load image: " #image "."); \
		return; \
	} \
} while (0)

static const uint8_t kSecSigningCertificate[] = {0x30, 0x82, 0x03, 0x83, 0x30, 0x82, 0x02, 0x6B, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x1E, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00, 0x30, 0x79, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x0A, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x49, 0x6E, 0x63, 0x2E, 0x31, 0x26, 0x30, 0x24, 0x06, 0x03, 0x55, 0x04, 0x0B, 0x13, 0x1D, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6F, 0x72, 0x69, 0x74, 0x79, 0x31, 0x2D, 0x30, 0x2B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x24, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x69, 0x50, 0x68, 0x6F, 0x6E, 0x65, 0x20, 0x43, 0x65, 0x72, 0x74, 0x69, 0x66, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x41, 0x75, 0x74, 0x68, 0x6F, 0x72, 0x69, 0x74, 0x79, 0x30, 0x1E, 0x17, 0x0D, 0x30, 0x38, 0x30, 0x35, 0x32, 0x31, 0x30, 0x32, 0x30, 0x34, 0x31, 0x35, 0x5A, 0x17, 0x0D, 0x32, 0x30, 0x30, 0x35, 0x32, 0x31, 0x30, 0x32, 0x30, 0x34, 0x31, 0x35, 0x5A, 0x30, 0x50, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x0A, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x49, 0x6E, 0x63, 0x2E, 0x31, 0x2C, 0x30, 0x2A, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x23, 0x41, 0x70, 0x70, 0x6C, 0x65, 0x20, 0x69, 0x50, 0x68, 0x6F, 0x6E, 0x65, 0x20, 0x4F, 0x53, 0x20, 0x41, 0x70, 0x70, 0x6C, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x53, 0x69, 0x67, 0x6E, 0x69, 0x6E, 0x67, 0x30, 0x81, 0x9F, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x81, 0x8D, 0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xB1, 0x1D, 0x55, 0x38, 0xAE, 0xEF, 0xF6, 0x30, 0xA5, 0x9B, 0x65, 0xAE, 0x79, 0x36, 0x01, 0x4D, 0x48, 0x02, 0x6E, 0x71, 0xB8, 0x67, 0xD2, 0xF8, 0x53, 0xF5, 0xD8, 0xB9, 0x27, 0xBD, 0xAD, 0x4B, 0xF7, 0x44, 0xF3, 0x5D, 0xD6, 0x83, 0x62, 0x31, 0x71, 0x20, 0x1D, 0xBE, 0x02, 0x91, 0x11, 0x42, 0xED, 0xD9, 0xCC, 0x29, 0xD8, 0x31, 0xE8, 0x60, 0x07, 0x1B, 0x07, 0x97, 0x74, 0x7F, 0xFA, 0x1D, 0x89, 0xDE, 0x85, 0x4B, 0xD5, 0x1F, 0xA4, 0xFE, 0x28, 0x2D, 0xD3, 0x29, 0x6E, 0xD4, 0x3F, 0xEB, 0x10, 0x99, 0x33, 0x11, 0x8C, 0xD4, 0xD4, 0x32, 0x15, 0xEE, 0xDF, 0xB3, 0x58, 0x2C, 0x29, 0x6C, 0x79, 0x48, 0x41, 0xAE, 0x0C, 0xDF, 0xE6, 0x8A, 0x2C, 0x2B, 0xA5, 0xE9, 0x1E, 0xD8, 0xB6, 0x71, 0xA2, 0xAB, 0x11, 0x28, 0x48, 0x72, 0xC5, 0xE3, 0x35, 0xA5, 0x0C, 0xDF, 0xE7, 0xAC, 0x44, 0x87, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x81, 0xC2, 0x30, 0x81, 0xBF, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x16, 0x06, 0x03, 0x55, 0x1D, 0x25, 0x01, 0x01, 0xFF, 0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03, 0x30, 0x10, 0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x63, 0x64, 0x06, 0x01, 0x03, 0x04, 0x02, 0x05, 0x00, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x29, 0x74, 0x91, 0xAC, 0x21, 0xD9, 0xCD, 0xA4, 0xBD, 0x78, 0xF0, 0x8A, 0x46, 0xF9, 0x0A, 0xB4, 0x6E, 0x06, 0xAC, 0x09, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xE7, 0x34, 0x2A, 0x2E, 0x22, 0xDE, 0x39, 0x60, 0x6B, 0xB4, 0x94, 0xCE, 0x77, 0x83, 0x61, 0x2F, 0x31, 0xA0, 0x7C, 0x35, 0x30, 0x38, 0x06, 0x03, 0x55, 0x1D, 0x1F, 0x04, 0x31, 0x30, 0x2F, 0x30, 0x2D, 0xA0, 0x2B, 0xA0, 0x29, 0x86, 0x27, 0x68, 0x74, 0x74, 0x70, 0x3A, 0x2F, 0x2F, 0x77, 0x77, 0x77, 0x2E, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D, 0x2F, 0x61, 0x70, 0x70, 0x6C, 0x65, 0x63, 0x61, 0x2F, 0x69, 0x70, 0x68, 0x6F, 0x6E, 0x65, 0x2E, 0x63, 0x72, 0x6C, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x8C, 0xEC, 0xB5, 0x3E, 0x50, 0x80, 0xCC, 0x0D, 0xF5, 0x1D, 0x2A, 0x24, 0x38, 0x1D, 0x60, 0xED, 0x32, 0x8E, 0xB2, 0x78, 0xBB, 0x73, 0x97, 0xF5, 0x90, 0x61, 0x4C, 0x35, 0xF2, 0x95, 0xDA, 0xB7, 0x97, 0xD3, 0x75, 0x4C, 0x05, 0xBE, 0xEE, 0xE3, 0xD1, 0x66, 0xF2, 0x36, 0xE8, 0xF1, 0xAD, 0x60, 0xDF, 0x92, 0x48, 0x6C, 0xD1, 0xC3, 0x95, 0x57, 0x22, 0x1F, 0xDC, 0x74, 0x3B, 0x36, 0xD6, 0xC9, 0x49, 0x43, 0xD0, 0x74, 0x9B, 0x74, 0xF3, 0xFD, 0xC8, 0x8E, 0x07, 0x79, 0x7B, 0x5C, 0xE0, 0x4B, 0x74, 0xB2, 0xBE, 0x05, 0xFE, 0x43, 0x68, 0xA2, 0x30, 0x04, 0xCC, 0x5B, 0x4B, 0x78, 0xB3, 0x08, 0x26, 0x3B, 0x28, 0x47, 0xCE, 0xF6, 0x59, 0xAB, 0xCC, 0x10, 0xE1, 0xBB, 0x55, 0x3C, 0x67, 0x55, 0x73, 0x98, 0xF2, 0x6E, 0xFE, 0x51, 0x80, 0xE7, 0x71, 0x54, 0xAF, 0x88, 0xE8, 0xDB, 0xE9, 0x73, 0xA9, 0x66, 0x17, 0x79, 0x70, 0x1B, 0x1C, 0xAB, 0x24, 0x74, 0x08, 0x20, 0x46, 0xC5, 0x99, 0x30, 0x3E, 0x13, 0x9A, 0x60, 0x9F, 0x08, 0x5B, 0xCC, 0x01, 0x26, 0xFA, 0x93, 0x6B, 0x72, 0xC7, 0xB6, 0xEC, 0x7E, 0x3B, 0x77, 0xE3, 0xEB, 0x85, 0x53, 0x82, 0x4B, 0xF7, 0x11, 0xF7, 0x5F, 0x7F, 0x1D, 0xDA, 0xA7, 0xFE, 0x24, 0xF5, 0x41, 0x7D, 0x10, 0xF1, 0xBF, 0xA6, 0x90, 0x86, 0xC8, 0x59, 0x98, 0xAF, 0x41, 0xFA, 0x91, 0x24, 0x7C, 0x2C, 0x38, 0x40, 0x97, 0xA2, 0xE8, 0x4F, 0x7A, 0xCD, 0x1A, 0xAD, 0x6F, 0xC0, 0x12, 0x1D, 0xA7, 0x59, 0xE5, 0xF5, 0x27, 0xF2, 0x00, 0x5C, 0xF0, 0xB6, 0x8F, 0x0E, 0xFB, 0xCE, 0x69, 0xAA, 0x1F, 0x21, 0x6A, 0xD8, 0xC7, 0x79, 0x1B, 0x4F, 0x1A, 0xB2, 0xC6, 0xC5, 0x9C, 0xEF, 0x11, 0x3E, 0x7B, 0xB1, 0xB7, 0x7E, 0xE8, 0x8C, 0xE0, 0xD1, 0xFE, 0x6D, 0x32};
#define kSecSigningCertificateLength sizeof(kSecSigningCertificate)
#define kSecSubjectCStr "Apple iPhone OS Application Signing"

/*
 * ---------------------------------------------------------------------------
 * Payload preparation
 * ---------------------------------------------------------------------------
 *
 * Without this, a perfectly installable .ipa can still die the instant it
 * launches:
 *
 *   dyld: Library not loaded: @rpath/Flutter.framework/Flutter
 *     Reason: tried: '…/Frameworks/Flutter.framework/Flutter' (errno=13)
 *
 *   … (code signature in '…/App.framework/App' not valid for use in process:
 *      mapped file has no cdhash, completely unsigned? Code has to be at least
 *      ad-hoc signed.)
 *
 * Two packaging defects cause that, and both are common in .ipa files that were
 * re-packed on Windows (FAT zip attributes) or assembled from an unlinked build:
 *
 *   1. The executables are not executable (0644). dyld has to mmap them with
 *      PROT_EXEC, which fails with EACCES.
 *   2. The executables (and sometimes every framework, including the
 *      dlopen()ed App.framework/App that carries the AOT snapshot) carry no
 *      code directory at all. The kernel refuses to map executable pages from
 *      an image that is "completely unsigned".
 *
 * So normalise permissions and ad-hoc sign whatever is still unsigned before
 * libmis ever looks at the bundle. Signing uses the ldid shipped with the
 * jailbreak bootstrap; if it is missing we still fix permissions and let the
 * normal fakesigning path do what it can.
 */

static NSString *ASU_ldidPath(void) {
	static NSString *ldidPath = nil;
	static dispatch_once_t onceToken;
	dispatch_once(&onceToken, ^{
		NSArray *candidates = [NSArray arrayWithObjects:
			@"/var/jb/usr/bin/ldid",
			@"/usr/bin/ldid",
			@"/var/jb/usr/local/bin/ldid",
			nil];
		NSFileManager *fileManager = [NSFileManager defaultManager];
		for (NSString *candidate in candidates) {
			if ([fileManager isExecutableFileAtPath:candidate]) {
				ldidPath = [candidate retain];
				break;
			}
		}
	});
	return ldidPath;
}

static BOOL ASU_entitlementValueIsSafe(NSString *value) {
	NSCharacterSet *unsafe = [NSCharacterSet characterSetWithCharactersInString:@"<>&\"'"];
	return [value rangeOfCharacterFromSet:unsafe].location == NSNotFound;
}

// Writes a plist describing the identity we are about to sign the payload with.
// The application-identifier keeps keychain access working for apps that expect
// it (flutter_secure_storage, for instance), which an entitlement-less ad-hoc
// signature would break.
static NSString *ASU_writeSynthesizedEntitlements(NSString *bundleIdentifier) {
	if (bundleIdentifier == nil || !ASU_entitlementValueIsSafe(bundleIdentifier)) {
		return nil;
	}

	NSString *directory = NSTemporaryDirectory();
	if (directory == nil || directory.length == 0) {
		directory = @"/tmp";
	}

	NSString *path = [directory stringByAppendingPathComponent:@"AppSyncUnified-signing-entitlements.plist"];
	NSString *xml = [NSString stringWithFormat:
		@"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		 "<plist version=\"1.0\">\n"
		 "<dict>\n"
		 "\t<key>application-identifier</key>\n\t<string>%@</string>\n"
		 "\t<key>keychain-access-groups</key>\n\t<array>\n\t\t<string>%@</string>\n\t\t<string>com.apple.token</string>\n\t</array>\n"
		 "\t<key>get-task-allow</key>\n\t<true/>\n"
		 "</dict>\n"
		 "</plist>\n",
		bundleIdentifier, bundleIdentifier];

	if (![xml writeToFile:path atomically:NO encoding:NSUTF8StringEncoding error:NULL]) {
		LOG(@"Could not write the entitlements used for ad-hoc signing.");
		return nil;
	}

	return path;
}

static BOOL ASU_adhocSignFile(NSString *ldid, NSString *entitlementsPath, NSString *filePath) {
	NSString *signFlag = [@"-S" stringByAppendingString:entitlementsPath];

	const char *argv[4];
	argv[0] = ldid.UTF8String;
	argv[1] = signFlag.UTF8String;
	argv[2] = filePath.UTF8String;
	argv[3] = NULL;

	pid_t pid = 0;
	int spawnStatus = posix_spawn(&pid, argv[0], NULL, NULL, (char * const *) argv, NULL);
	if (spawnStatus != 0) {
		LOG(@"posix_spawn(ldid) failed for %@ (%d).", filePath, spawnStatus);
		return NO;
	}

	int waitStatus = 0;
	if (waitpid(pid, &waitStatus, 0) < 0) {
		LOG(@"waitpid(ldid) failed for %@.", filePath);
		return NO;
	}

	BOOL succeeded = WIFEXITED(waitStatus) && WEXITSTATUS(waitStatus) == 0;
	if (!succeeded) {
		LOG(@"ldid failed for %@ (status 0x%x).", filePath, waitStatus);
	}
	return succeeded;
}

static void ASU_preparePayload(NSString *bundlePath, NSString *bundleIdentifier) {
	if (bundlePath == nil) {
		return;
	}

	NSFileManager *fileManager = [NSFileManager defaultManager];
	BOOL isDirectory = NO;
	if (![fileManager fileExistsAtPath:bundlePath isDirectory:&isDirectory] || !isDirectory) {
		return;
	}

	chmod(bundlePath.fileSystemRepresentation, 0755);

	NSMutableArray *unsignedExecutables = [[NSMutableArray alloc] init];
	NSUInteger normalized = 0;

	NSDirectoryEnumerator *enumerator = [fileManager enumeratorAtPath:bundlePath];
	NSString *relativePath = nil;
	while ((relativePath = [enumerator nextObject]) != nil) {
		NSString *fullPath = [bundlePath stringByAppendingPathComponent:relativePath];
		BOOL entryIsDirectory = NO;
		if (![fileManager fileExistsAtPath:fullPath isDirectory:&entryIsDirectory]) {
			continue;
		}

		const char *fileSystemPath = fullPath.fileSystemRepresentation;

		if (entryIsDirectory) {
			chmod(fileSystemPath, 0755);
			continue;
		}

		int state = machoCodeSignatureState(fileSystemPath);
		if (state == kMachOStateNotMachO) {
			// Leave scripts and other plain files exactly as they are, but make
			// sure nothing is unreadable.
			struct stat st;
			if (stat(fileSystemPath, &st) == 0) {
				chmod(fileSystemPath, st.st_mode | S_IRUSR | S_IRGRP | S_IROTH);
			}
			continue;
		}

		struct stat st;
		mode_t mode = 0755;
		if (stat(fileSystemPath, &st) == 0 && (st.st_mode & 0777) != mode) {
			normalized++;
		}
		chmod(fileSystemPath, mode);

		if (state == kMachOStateUnsigned) {
			[unsignedExecutables addObject:fullPath];
		}
	}

	if (normalized > 0) {
		LOG(@"Normalised the permissions of %lu executable(s) in %@.", (unsigned long) normalized, bundlePath);
	}

	if (unsignedExecutables.count == 0) {
		[unsignedExecutables release];
		return;
	}

	NSString *ldid = ASU_ldidPath();
	if (ldid == nil) {
		LOG(@"%lu executable(s) in %@ are unsigned, but ldid is not available to fix that.",
			(unsigned long) unsignedExecutables.count, bundlePath);
		[unsignedExecutables release];
		return;
	}

	NSString *entitlementsPath = ASU_writeSynthesizedEntitlements(bundleIdentifier);
	NSString *signFlagPath = entitlementsPath;
	if (signFlagPath == nil) {
		// Signing without entitlements is still better than leaving the image
		// unloadable; keychain-backed features may not work afterwards.
		NSString *directory = NSTemporaryDirectory() ?: @"/tmp";
		signFlagPath = [directory stringByAppendingPathComponent:@"AppSyncUnified-empty-entitlements.plist"];
		[@"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict/></plist>\n"
			writeToFile:signFlagPath atomically:NO encoding:NSUTF8StringEncoding error:NULL];
	}

	NSUInteger signedCount = 0;
	for (NSString *executablePath in unsignedExecutables) {
		if (ASU_adhocSignFile(ldid, signFlagPath, executablePath)) {
			chmod(executablePath.fileSystemRepresentation, 0755);
			signedCount++;
		}
	}

	if (signedCount > 0) {
		LOG(@"Ad-hoc signed %lu unsigned executable(s) in %@.", (unsigned long) signedCount, bundlePath);
	}

	if (entitlementsPath != nil) {
		unlink(entitlementsPath.fileSystemRepresentation);
	}
	if (signFlagPath != entitlementsPath) {
		unlink(signFlagPath.fileSystemRepresentation);
	}

	[unsignedExecutables release];
}

static NSString *ASU_bundleIdentifierForBundlePath(NSString *path) {
	NSString *bundleIdentifier = [[NSBundle bundleWithPath:path] bundleIdentifier];
	if (bundleIdentifier.length > 0) {
		return bundleIdentifier;
	}

	// The bundle is too broken for NSBundle to parse its Info.plist (or the
	// payload has none at all) — fall back to the .app directory name so an
	// application-identifier can still be synthesised for it.
	NSString *lastComponent = [[path stringByStandardizingPath] lastPathComponent];
	if (lastComponent.length == 0) {
		return nil;
	}

	bundleIdentifier = [lastComponent stringByDeletingPathExtension];
	if (bundleIdentifier.length == 0) {
		return nil;
	}

	LOG(@"Falling back to the bundle directory name for the bundle identifier: %@", bundleIdentifier);
	return bundleIdentifier;
}

static NSString *ASU_executablePathForBundlePath(NSString *path) {
	NSString *executablePath = [[NSBundle bundleWithPath:path] executablePath];
	NSArray *paths = [executablePath pathComponents];
	if (paths.count > 0 && [paths.lastObject isEqualToString:@"Cydia"]) {
		NSMutableArray *newPaths = [NSMutableArray arrayWithArray:paths];
		newPaths[newPaths.count - 1] = @"MobileCydia";
		executablePath = [NSString pathWithComponents:newPaths];
	}
	return executablePath;
}

static NSString *ASU_binaryPathForBundlePath(NSString *path) {
	NSString *executablePath = ASU_executablePathForBundlePath(path);
	if (executablePath.length > 0) {
		return executablePath;
	}

	NSDictionary *appBundleInfoPlist = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
	NSString *executableName = [appBundleInfoPlist objectForKey:@"CFBundleExecutable"];
	if ([executableName isKindOfClass:[NSString class]] && executableName.length > 0) {
		return [path stringByAppendingPathComponent:executableName];
	}

	return nil;
}

// Returns a mutable dictionary of the executable's embedded entitlements. An
// empty dictionary is returned for an executable that carries no code
// signature at all, or one whose entitlements cannot be parsed — callers must
// always be able to fall back to a synthesised application-identifier.
static NSMutableDictionary *ASU_embeddedEntitlementsForExecutablePath(NSString *executablePath) {
	NSMutableDictionary *entitlements = [[NSMutableDictionary alloc] init];

	if (executablePath == nil) {
		return entitlements;
	}

	NSMutableData *data = [NSMutableData data];
	int ret = copyEntitlementDataFromFile(executablePath.UTF8String, (CFMutableDataRef) data);
	if (ret != kCopyEntSuccess) {
		LOG(@"Failed to fetch entitlements: %@", (NSString *) entErrorString(ret));
		return entitlements;
	}

	if (data.length == 0) {
		LOG(@"The executable carries no embedded entitlements (it is not signed at all).");
		return entitlements;
	}

	NSError *error = nil;
	id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:&error];
	if ([plist isKindOfClass:[NSDictionary class]]) {
		[entitlements addEntriesFromDictionary:(NSDictionary *) plist];
	} else {
		LOG(@"Embedded entitlements are not a property list dictionary, ignoring them: %@", error);
	}

	return entitlements;
}

/*
 * installd's _validateApplicationIdentifierForNewBundleSigningInfo: rejects
 * any bundle whose signing information does not carry an
 * application-identifier entitlement, and it does so *after* the signature
 * check has already been dealt with — so AppSync cannot help unless the field
 * exists.
 *
 * A fully unsigned IPA has no LC_CODE_SIGNATURE, which means there is nowhere
 * to read an application-identifier from, and libmis' own signing information
 * for it contains no entitlements at all. Synthesise the entitlement from the
 * bundle itself instead, mirroring what the system does for a normally signed
 * app ("<team-identifier>.<bundle-identifier>").
 */
static void ASU_addApplicationIdentifierIfMissing(NSMutableDictionary *entitlements, NSString *bundleIdentifier) {
	if (entitlements == nil || bundleIdentifier == nil) {
		return;
	}

	if ([entitlements objectForKey:@"application-identifier"] != nil) {
		return;
	}

	NSString *applicationIdentifier = nil;
	id teamIdentifier = [entitlements objectForKey:@"com.apple.developer.team-identifier"];
	if ([teamIdentifier isKindOfClass:[NSString class]] && [(NSString *) teamIdentifier length] > 0) {
		applicationIdentifier = [NSString stringWithFormat:@"%@.%@", teamIdentifier, bundleIdentifier];
	} else {
		applicationIdentifier = bundleIdentifier;
	}

	[entitlements setObject:applicationIdentifier forKey:@"application-identifier"];
	LOG(@"Synthesised application-identifier == %@", applicationIdentifier);
}

static void copyIdentifierAndEntitlements(NSString *path, NSString **identifier, NSDictionary **info) {
	if (path == nil || identifier == NULL || info == NULL) {
		LOG(@"copyIdentifierAndEntitlements: All arguments are NULL, returning.");
		return;
	}

	LOG(@"Bundle path == %@", path);

	NSString *bundleIdentifier = ASU_bundleIdentifierForBundlePath(path);
	if (bundleIdentifier != nil) {
		*identifier = [bundleIdentifier copy];
		LOG(@"Bundle ID == %@", bundleIdentifier);
	}

	NSString *executablePath = ASU_executablePathForBundlePath(path);
	LOG(@"Bundle executable path == %@", executablePath);

	NSMutableDictionary *entitlements = ASU_embeddedEntitlementsForExecutablePath(executablePath);
	ASU_addApplicationIdentifierIfMissing(entitlements, bundleIdentifier);

	*info = [entitlements copy];
	[entitlements release];
}

DECL_FUNC(SecCertificateCreateWithData, SecCertificateRef, CFAllocatorRef allocator, CFDataRef data) {
	SecCertificateRef result = original_SecCertificateCreateWithData(allocator, data);
	LOG(@"Original SecCertificateRef == %@", (NSData *)result);
	if (result == NULL) {
		CFDataRef dataRef = CFDataCreate(NULL, kSecSigningCertificate, kSecSigningCertificateLength);
		LOG(@"Generated SecCertificateRef == %@", (NSData *)dataRef);
		if (data != NULL && CFEqual(dataRef, data)) {
			result = (SecCertificateRef)dataRef;
		} else {
			CFRelease(dataRef);
		}
	}
	return result;
}

DECL_FUNC(SecCertificateCopySubjectSummary, CFStringRef, SecCertificateRef certificate) {
	if (CFGetTypeID(certificate) == CFDataGetTypeID()) {
		return CFStringCreateWithCString(NULL, kSecSubjectCStr, kCFStringEncodingUTF8);
	}
	CFStringRef result = original_SecCertificateCopySubjectSummary(certificate);
	return result;
}

static uintptr_t ASU_MISValidateSignatureAndCopyInfo(NSString *path, NSDictionary **info) {
	if (access(DPKG_PATH, F_OK) == -1) {
		printf("You seem to have installed AppSync Unified from an APT repository that is not cydia.akemi.ai.\n");
		printf("Please make sure that you download AppSync Unified from the official repository to ensure proper operation.\n");
	}

	if (info == NULL) {
		LOG(@"Signing information is NULL.");
	} else {
		// Fix up the payload itself (permissions, missing ad-hoc signatures)
		// before anything reads its entitlements or code directory hash.
		NSString *payloadIdentifier = ASU_bundleIdentifierForBundlePath(path);
		ASU_preparePayload(path, payloadIdentifier);

	if (*info == nil) {
		LOG(@"Signing information is nil, generating and returning fake signing information…");
		if (kCFCoreFoundationVersionNumber >= kCFCoreFoundationVersionNumber_iOS_8_0) {
			static dispatch_once_t onceToken;
			dispatch_once(&onceToken, ^{
				MSImageRef imageSec;
				LOG(@"Loading and injecting into Security.framework…");
				LOAD_IMAGE(imageSec, "/System/Library/Frameworks/Security.framework/Security");
				LOG(@"Hooking SecCertificateCreateWithData…");
				HOOK_FUNC(SecCertificateCreateWithData, imageSec);
				LOG(@"Hooking SecCertificateCopySubjectSummary…");
				HOOK_FUNC(SecCertificateCopySubjectSummary, imageSec);
			});

			NSMutableDictionary *fakeInfo = [[NSMutableDictionary alloc] init];
			NSDictionary *entitlements = nil;
			NSString *identifier = nil;

			copyIdentifierAndEntitlements(path, &identifier, &entitlements);

			if (entitlements != nil) {
				[fakeInfo setObject:entitlements forKey:@"Entitlements"];
				if ([[fakeInfo objectForKey:@"Entitlements"] objectForKey:@"com.apple.developer.team-identifier"] != nil) {
					[fakeInfo setObject:[[fakeInfo objectForKey:@"Entitlements"] objectForKey:@"com.apple.developer.team-identifier"] forKey:@"TeamID"];
				}
				[entitlements release];
			}
			if (identifier != nil) {
				[fakeInfo setObject:identifier forKey:@"SigningID"];
				[identifier release];
			}

			amfid_cdhash_t computedCdHash = {};

			NSString *binaryPath = ASU_binaryPathForBundlePath(path);

			if (binaryPath != nil && find_cdhash([binaryPath UTF8String], &computedCdHash)) {
				[fakeInfo setObject:[NSData dataWithBytes:computedCdHash length:sizeof(computedCdHash)] forKey:@"CdHash"];
			}
			
			[fakeInfo setObject:[NSData dataWithBytes:kSecSigningCertificate length:kSecSigningCertificateLength] forKey:@"SignerCertificate"];
			[fakeInfo setObject:[NSDate date] forKey:@"SigningTime"];
			[fakeInfo setObject:[NSNumber numberWithBool:NO] forKey:@"ValidatedByProfile"];
			[fakeInfo setObject:[NSNumber numberWithBool:NO] forKey:@"ValidatedByUniversalProfile"];
			[fakeInfo setObject:[NSNumber numberWithBool:NO] forKey:@"ValidatedByLocalProfile"];
			[fakeInfo setObject:[NSNumber numberWithInt:0x20100] forKey:@"SignatureVersion"];

			// AppSync Unified treats all fakesigned apps as App Store apps.
			// SignerType 2 == App Store app
			// SignerType 3 == Developer-signed app
			[fakeInfo setObject:[NSNumber numberWithInt:2] forKey:@"SignerType"];

			*info = fakeInfo;
			LOG(@"Generated fake signing information == %@", *info);
		}
	} else {
		LOG(@"Original signing information is valid, proceeding without generating fake signing information…");
		LOG(@"Original signing information == %@", *info);

		/*
		 * libmis also hands back *partially* formed signing information in some
		 * cases — an embedded signature that exists but cannot be used (an
		 * expired certificate, a broken code directory, a signature that no
		 * longer matches the binary, …). installd still demands
		 * application-identifier at the verification stage in that situation,
		 * so fill in only the gaps that are actually missing and leave every
		 * other field the system reported untouched.
		 */
		NSDictionary *existingEntitlements = [*info objectForKey:@"Entitlements"];
		BOOL missingApplicationIdentifier = ![existingEntitlements isKindOfClass:[NSDictionary class]] || [existingEntitlements objectForKey:@"application-identifier"] == nil;
		BOOL missingCdHash = [*info objectForKey:@"CdHash"] == nil;
		BOOL missingSigningID = [*info objectForKey:@"SigningID"] == nil;

		if (missingApplicationIdentifier || missingCdHash || missingSigningID) {
			NSMutableDictionary *repairedInfo = [[NSMutableDictionary alloc] initWithDictionary:*info];
			NSString *bundleIdentifier = ASU_bundleIdentifierForBundlePath(path);

			if (missingSigningID && bundleIdentifier != nil) {
				[repairedInfo setObject:bundleIdentifier forKey:@"SigningID"];
			}

			if (missingApplicationIdentifier) {
				NSMutableDictionary *repairedEntitlements = nil;
				if ([existingEntitlements isKindOfClass:[NSDictionary class]]) {
					repairedEntitlements = [[NSMutableDictionary alloc] initWithDictionary:existingEntitlements];
				} else {
					repairedEntitlements = [[NSMutableDictionary alloc] init];
				}

				ASU_addApplicationIdentifierIfMissing(repairedEntitlements, bundleIdentifier);

				[repairedInfo setObject:repairedEntitlements forKey:@"Entitlements"];
				[repairedEntitlements release];
			}

			if (missingCdHash) {
				NSString *binaryPath = ASU_binaryPathForBundlePath(path);
				amfid_cdhash_t computedCdHash = {};
				if (binaryPath != nil && find_cdhash([binaryPath UTF8String], &computedCdHash)) {
					[repairedInfo setObject:[NSData dataWithBytes:computedCdHash length:sizeof(computedCdHash)] forKey:@"CdHash"];
				}
			}

			*info = repairedInfo;
			LOG(@"Repaired signing information == %@", *info);
		}
	}

	} // end of: info != NULL
	return 0;
}

// iOS 14 changed the name of the symbol MISValidateSignatureAndCopyInfo to MISValidateSignatureAndCopyInfoWithProgress
DECL_FUNC(MISValidateSignatureAndCopyInfoWithProgress, uintptr_t, NSString *path, NSDictionary *options, NSDictionary **info, uintptr_t d) {
	original_MISValidateSignatureAndCopyInfoWithProgress(path, options, info, d);
	return ASU_MISValidateSignatureAndCopyInfo(path, info);
}

DECL_FUNC(MISValidateSignatureAndCopyInfo, uintptr_t, NSString *path, NSDictionary *options, NSDictionary **info) {
	original_MISValidateSignatureAndCopyInfo(path, options, info);
	return ASU_MISValidateSignatureAndCopyInfo(path, info);
}

%ctor {
	@autoreleasepool {
		LOG(@"kCFCoreFoundationVersionNumber = %f", kCFCoreFoundationVersionNumber);
		MSImageRef image;
		LOG(@"Loading and injecting into libmis.dylib…");
		LOAD_IMAGE(image, "/usr/lib/libmis.dylib");
		do {
			void *_MISValidateSignatureAndCopyInfoWithProgress = MSFindSymbol(image, "_MISValidateSignatureAndCopyInfoWithProgress");
			if (_MISValidateSignatureAndCopyInfoWithProgress == NULL) {
				// I contemplated adding a version check here, but it's unnecessary with the way I implemented this logic.
				// It's cleaner this way anyway — juuuuust in case there exists some bizarre version of iOS 13 or whatever that uses MISValidateSignatureAndCopyInfoWithProgress for some reason wwww
				LOG(@"Failed to find symbol: MISValidateSignatureAndCopyInfoWithProgress.");
				LOG(@"Now attempting to find MISValidateSignatureAndCopyInfo instead.");
				void *_MISValidateSignatureAndCopyInfo = MSFindSymbol(image, "_MISValidateSignatureAndCopyInfo");
				if (_MISValidateSignatureAndCopyInfo == NULL) {
					LOG(@"Failed to find symbol: MISValidateSignatureAndCopyInfo.");
					return;
				} else {
					LOG(@"Hooking MISValidateSignatureAndCopyInfo…");
					MSHookFunction(_MISValidateSignatureAndCopyInfo, (void *)custom_MISValidateSignatureAndCopyInfo, (void **)&original_MISValidateSignatureAndCopyInfo);
				}
			} else {
				LOG(@"Hooking MISValidateSignatureAndCopyInfoWithProgress…");
				MSHookFunction(_MISValidateSignatureAndCopyInfoWithProgress, (void *)custom_MISValidateSignatureAndCopyInfoWithProgress, (void **)&original_MISValidateSignatureAndCopyInfoWithProgress);
			}
		} while(0);
	}
}
