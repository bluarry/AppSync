/*
 * Registers the payload's cdhashes with the jailbreak's root trust cache.
 *
 * AppSync's faked signing information only gets an app past installd's
 * install-time check. Launching it is decided by the kernel, which needs the
 * image's cdhash to be trusted; an unsigned or ad-hoc signed payload has no
 * certificate chain, so it is refused at exec with EBADEXEC (0x55) unless its
 * cdhash is in the trust cache. Doing that here makes "install then open" work
 * without any manual step.
 *
 * Plain C only: this runs inside installd, where Foundation calls from a tweak
 * have crashed the daemon.
 */

#include "trustcache.h"

#include <CommonCrypto/CommonDigest.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ROOT_PATH
#define ROOT_PATH(path) path
#endif

#define ASU_TC_LOG "/var/tmp/asu_trustcache.log"

// The registration has to happen out of process: dlopen()ing libjailbreak inside
// installd installs its hooks in this daemon and leaves its Objective-C state
// broken, which then crashes installd on the next dictionary lookup.
extern char **environ;

static FILE *gLog = NULL;

static void ASUTCLog(const char *format, ...) {
	if (gLog == NULL) {
		gLog = fopen(ASU_TC_LOG, "a");
	}
	if (gLog == NULL) {
		return;
	}
	va_list args;
	va_start(args, format);
	vfprintf(gLog, format, args);
	va_end(args);
	fputc('\n', gLog);
	fflush(gLog);
}

static const char *JbctlPath(void) {
	static char resolved[PATH_MAX];
	if (resolved[0] != '\0') {
		return resolved;
	}

	const char *candidates[] = {
		ROOT_PATH("/usr/bin/jbctl"),
		"/var/jb/usr/bin/jbctl",
		"/usr/bin/jbctl",
		NULL,
	};
	for (int i = 0; candidates[i] != NULL; ++i) {
		if (access(candidates[i], X_OK) == 0) {
			snprintf(resolved, sizeof(resolved), "%s", candidates[i]);
			return resolved;
		}
	}
	return NULL;
}

static bool AddCdhash(const uint8_t cdhash[20]) {
	const char *jbctl = JbctlPath();
	if (jbctl == NULL) {
		return false; // no jbctl on this jailbreak
	}

	char hex[41];
	for (int i = 0; i < 20; ++i) {
		snprintf(hex + i * 2, 3, "%02x", cdhash[i]);
	}

	const char *arguments[] = { jbctl, "trustcache", "add", hex, NULL };
	pid_t child = 0;
	if (posix_spawn(&child, jbctl, NULL, NULL, (char * const *) arguments, environ) != 0) {
		ASUTCLog("  spawn %s failed (errno=%d)", jbctl, errno);
		return false;
	}

	int waitStatus = 0;
	if (waitpid(child, &waitStatus, 0) < 0) {
		return false;
	}
	return WIFEXITED(waitStatus) && WEXITSTATUS(waitStatus) == 0;
}
static bool ReadAt(FILE *file, long offset, void *buffer, size_t length) {
	if (offset < 0) {
		return false;
	}
	return fseek(file, offset, SEEK_SET) == 0 && fread(buffer, 1, length, file) == length;
}

/*
 * Walks one image: true and the cdhash when it is a thin arm64 Mach-O with an
 * embedded CodeDirectory. hasCms is set when a CMS (certificate) blob is
 * present, i.e. the image does not need a trust-cache entry.
 */
static bool ReadImageFacts(const char *path, uint8_t cdhash[20], bool *hasCms) {
	*hasCms = false;

	FILE *file = fopen(path, "rb");
	if (file == NULL) {
		return false;
	}

	uint32_t magic = 0;
	uint32_t ncmds = 0;
	if (!ReadAt(file, 0, &magic, 4) || magic != 0xfeedfacf || !ReadAt(file, 16, &ncmds, 4)) {
		fclose(file);
		return false;
	}

	long walk = 32;
	uint32_t signatureOffset = 0;
	uint32_t signatureSize = 0;
	bool found = false;
	for (uint32_t i = 0; i < ncmds; ++i) {
		uint32_t cmd = 0;
		uint32_t cmdsize = 0;
		if (!ReadAt(file, walk, &cmd, 4) || !ReadAt(file, walk + 4, &cmdsize, 4) || cmdsize < 8) {
			break;
		}
		if (cmd == 0x1d) {
			ReadAt(file, walk + 8, &signatureOffset, 4);
			ReadAt(file, walk + 12, &signatureSize, 4);
			found = true;
			break;
		}
		walk += cmdsize;
	}

	if (!found || signatureSize < 12) {
		fclose(file);
		return false;
	}

	uint32_t count = 0;
	if (!ReadAt(file, (long) signatureOffset + 8, &count, 4)) {
		fclose(file);
		return false;
	}
	count = ntohl(count);
	if (count > 256) {
		fclose(file);
		return false;
	}

	bool haveCd = false;
	for (uint32_t i = 0; i < count; ++i) {
		uint32_t type = 0;
		uint32_t offset = 0;
		if (!ReadAt(file, (long) signatureOffset + 12 + (long) i * 8, &type, 4) ||
			!ReadAt(file, (long) signatureOffset + 16 + (long) i * 8, &offset, 4)) {
			break;
		}
		type = ntohl(type);
		offset = ntohl(offset);

		if (type == 0x10000) { // CSSLOT_SIGNATURESLOT: CMS
			*hasCms = true;
			continue;
		}
		if (type != 0) { // only the primary CodeDirectory matters here
			continue;
		}

		uint32_t length = 0;
		if (!ReadAt(file, (long) signatureOffset + (long) offset + 4, &length, 4)) {
			break;
		}
		length = ntohl(length);
		if (length < 8 || length > 65536) {
			break;
		}

		uint8_t *blob = (uint8_t *) malloc(length);
		if (blob == NULL) {
			break;
		}
		if (ReadAt(file, (long) signatureOffset + (long) offset, blob, length)) {
			uint8_t digest[CC_SHA256_DIGEST_LENGTH];
			CC_SHA256(blob, (CC_LONG) length, digest);
			memcpy(cdhash, digest, 20);
			haveCd = true;
		}
		free(blob);
		break;
	}

	fclose(file);
	return haveCd;
}

static size_t RegisterTree(const char *root, int depth, size_t *registered) {
	if (depth > 8) {
		return 0;
	}
	DIR *directory = opendir(root);
	if (directory == NULL) {
		return 0;
	}

	size_t inspected = 0;
	struct dirent *entry = NULL;
	while ((entry = readdir(directory)) != NULL) {
		if (entry->d_name[0] == '.') {
			continue;
		}
		char path[PATH_MAX];
		snprintf(path, sizeof(path), "%s/%s", root, entry->d_name);

		struct stat info;
		if (lstat(path, &info) != 0) {
			continue;
		}
		if (S_ISDIR(info.st_mode)) {
			inspected += RegisterTree(path, depth + 1, registered);
			continue;
		}
		if (!S_ISREG(info.st_mode)) {
			continue;
		}

		uint8_t cdhash[20];
		bool hasCms = false;
		if (!ReadImageFacts(path, cdhash, &hasCms)) {
			continue;
		}
		inspected++;

		if (hasCms) {
			continue; // certificate-signed: the kernel can verify it by itself
		}

		if (AddCdhash(cdhash)) {
			(*registered)++;
		}
	}

	closedir(directory);
	return inspected;
}

bool asuRegisterPayloadTrustcaches(const char *bundlePath) {
	if (bundlePath == NULL) {
		return false;
	}
	if (JbctlPath() == NULL) {
		ASUTCLog("no jbctl on this jailbreak; payload cdhashes were not registered");
		return false;
	}

	size_t registered = 0;
	size_t inspected = RegisterTree(bundlePath, 0, &registered);
	if (registered > 0) {
		ASUTCLog("registered %zu cdhash(es) of %zu image(s) in %s", registered, inspected, bundlePath);
	}
	return registered > 0;
}
