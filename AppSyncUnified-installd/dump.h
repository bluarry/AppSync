#include <CoreFoundation/CoreFoundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Copies the embedded entitlements plist of a Mach-O executable into output.
 *
 * kCopyEntSuccess means "the Mach-O was parsed"; the output may legitimately
 * stay empty, which is what happens for a completely unsigned executable that
 * has no LC_CODE_SIGNATURE load command (and therefore no entitlements).
 */
int copyEntitlementDataFromFile(const char *path, CFMutableDataRef output);

enum {
	kCopyEntSuccess = 0,
	kCopyEntArgumentNull = 1,
	kCopyEntMapFail = 2,
	kCopyEntMachO = 3,
	kCopyEntUnknown = 4
};

#ifdef DEBUG
#include <CoreFoundation/CFLogUtilities.h>
CFStringRef entErrorString(int code);
#endif

#ifdef __cplusplus
}
#endif
