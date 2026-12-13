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
	kMachOStateNotMachO = -1,
	kMachOStateUnsigned = 0,
	kMachOStateSigned = 1
};

/*
 * Reports whether path is a Mach-O at all, and whether it carries a usable
 * LC_CODE_SIGNATURE (a load command pointing at non-empty signature data).
 *
 * iOS refuses to exec or dlopen an image without a code directory ("Code has to
 * be at least ad-hoc signed"), so callers use this to decide whether a payload
 * executable still needs an ad-hoc signature before the install can succeed.
 */
int machoCodeSignatureState(const char *path);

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
