#ifndef ASU_TRUSTCACHE_H
#define ASU_TRUSTCACHE_H

#include <stdbool.h>

/*
 * Registers the cdhash of every ad-hoc/unsigned Mach-O inside bundlePath with
 * the jailbreak's root trust cache, so the app can actually be launched after
 * installd finishes installing it. Pure C: safe to call from inside installd.
 *
 * Returns true when at least one cdhash was registered.
 */
bool asuRegisterPayloadTrustcaches(const char *bundlePath);

#endif /* ASU_TRUSTCACHE_H */
