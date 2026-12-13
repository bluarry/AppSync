#ifndef APPSYNC_SIGNER_H
#define APPSYNC_SIGNER_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Ad-hoc signs a thin Mach-O image in place, the same way `ldid -S` does:
 * builds a CodeDirectory over the (rewritten) header and the original pages,
 * wraps it together with the given entitlements XML in an embedded SuperBlob,
 * appends it to the image and (re)writes LC_CODE_SIGNATURE / __LINKEDIT.
 *
 * On success the image carries a SHA-256 code directory, so the kernel is
 * willing to map its executable pages ("Code has to be at least ad-hoc
 * signed") and libmis can read the entitlements back out of it.
 *
 * Returns false (leaving the file untouched) for anything this cannot handle
 * safely: fat/universal images, malformed load commands, or a missing load
 * command area to extend.
 */
bool asuAdhocSignMachO(const char *path, const char *identifier,
	const char *entitlementsXml, size_t entitlementsLength);

#ifdef __cplusplus
}
#endif

#endif
