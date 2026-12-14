/*
 * asu_trustd — keeps the jailbreak's root trust cache in sync with the apps
 * installed in the container directory.
 *
 * Why this exists: AppSync gets a fakesigned app past installd, but the kernel
 * still refuses to exec an image whose cdhash is not trusted, so the app fails
 * to open with EBADEXEC (0x55) right after a successful install. Registering the
 * cdhash fixes it. Doing that from inside installd crashed that daemon, and a
 * launchd job cannot write into app containers — but this only has to *read*
 * them and spawn jbctl, which both work.
 */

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
#include <time.h>
#include <unistd.h>

#ifndef ROOT_PATH
#define ROOT_PATH(path) path
#endif

#define ASU_APP_ROOT "/private/var/containers/Bundle/Application"
#define ASU_LOG "/var/tmp/asu_trustd.log"
#define ASU_INTERVAL 3

extern char **environ;

static FILE *gLog = NULL;

static void Log(const char *format, ...) {
	if (gLog == NULL) {
		gLog = fopen(ASU_LOG, "a");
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

static bool ReadAt(FILE *file, long offset, void *buffer, size_t length) {
	if (offset < 0) {
		return false;
	}
	return fseek(file, offset, SEEK_SET) == 0 && fread(buffer, 1, length, file) == length;
}

// cdhash of a thin arm64 Mach-O, plus whether it carries a CMS blob.
static bool ImageFacts(const char *path, uint8_t cdhash[20], bool *hasCms) {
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
	uint32_t sigOffset = 0;
	uint32_t sigSize = 0;
	bool found = false;
	for (uint32_t i = 0; i < ncmds; ++i) {
		uint32_t cmd = 0;
		uint32_t cmdsize = 0;
		if (!ReadAt(file, walk, &cmd, 4) || !ReadAt(file, walk + 4, &cmdsize, 4) || cmdsize < 8) {
			break;
		}
		if (cmd == 0x1d) {
			ReadAt(file, walk + 8, &sigOffset, 4);
			ReadAt(file, walk + 12, &sigSize, 4);
			found = true;
			break;
		}
		walk += cmdsize;
	}
	if (!found || sigSize < 12) {
		fclose(file);
		return false;
	}

	uint32_t count = 0;
	if (!ReadAt(file, (long) sigOffset + 8, &count, 4)) {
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
		if (!ReadAt(file, (long) sigOffset + 12 + (long) i * 8, &type, 4) ||
			!ReadAt(file, (long) sigOffset + 16 + (long) i * 8, &offset, 4)) {
			break;
		}
		type = ntohl(type);
		offset = ntohl(offset);

		if (type == 0x10000) {
			*hasCms = true;
			continue;
		}
		if (type != 0) {
			continue;
		}

		uint32_t length = 0;
		if (!ReadAt(file, (long) sigOffset + (long) offset + 4, &length, 4)) {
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
		if (ReadAt(file, (long) sigOffset + (long) offset, blob, length)) {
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

static bool RegisterCdhash(const uint8_t cdhash[20]) {
	const char *jbctl = JbctlPath();
	if (jbctl == NULL) {
		return false;
	}

	char hex[41];
	for (int i = 0; i < 20; ++i) {
		snprintf(hex + i * 2, 3, "%02x", cdhash[i]);
	}

	const char *arguments[] = { jbctl, "trustcache", "add", hex, NULL };
	pid_t child = 0;
	if (posix_spawn(&child, jbctl, NULL, NULL, (char * const *) arguments, environ) != 0) {
		return false;
	}
	int waitStatus = 0;
	if (waitpid(child, &waitStatus, 0) < 0) {
		return false;
	}
	return WIFEXITED(waitStatus) && WEXITSTATUS(waitStatus) == 0;
}

static size_t RegisterTree(const char *root, int depth) {
	if (depth > 6) {
		return 0;
	}
	DIR *directory = opendir(root);
	if (directory == NULL) {
		return 0;
	}

	size_t registered = 0;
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
			registered += RegisterTree(path, depth + 1);
			continue;
		}
		if (!S_ISREG(info.st_mode)) {
			continue;
		}

		uint8_t cdhash[20];
		bool hasCms = false;
		if (!ImageFacts(path, cdhash, &hasCms) || hasCms) {
			continue;
		}
		if (RegisterCdhash(cdhash)) {
			registered++;
		}
	}

	closedir(directory);
	return registered;
}

// The kernel trust cache only lives in memory: a reboot or a re-jailbreak
// rebuilds it and drops everything registered here, so every so often the change
// tracking is thrown away and every bundle is registered again.
#define ASU_FULL_PASS_EVERY 40  // 40 * ASU_INTERVAL seconds (~2 minutes)

// Remembers which bundles were already processed, keyed by path and directory
// mtime, so the daemon does not re-register dozens of images every few seconds.
#define ASU_SEEN_MAX 128
static struct {
	char path[PATH_MAX];
	long mtime;
} gSeen[ASU_SEEN_MAX];
static size_t gSeenCount = 0;

static void ForgetSeen(void) {
	gSeenCount = 0;
}

// Returns 0 when the bundle should be scanned, -1 when it was already handled.
static int SeenSlot(const char *path, long mtime) {
	for (size_t i = 0; i < gSeenCount; ++i) {
		if (strcmp(gSeen[i].path, path) == 0) {
			if (gSeen[i].mtime == mtime) {
				return -1;
			}
			gSeen[i].mtime = mtime;
			return 0;
		}
	}
	if (gSeenCount >= ASU_SEEN_MAX) {
		return -1;
	}
	snprintf(gSeen[gSeenCount].path, PATH_MAX, "%s", path);
	gSeen[gSeenCount].mtime = mtime;
	gSeenCount++;
	return 0;
}

static void ScanOnce(bool fullPass) {
	if (fullPass) {
		ForgetSeen();
	}
	DIR *root = opendir(ASU_APP_ROOT);
	if (root == NULL) {
		return;
	}

	size_t total = 0;
	struct dirent *container = NULL;
	while ((container = readdir(root)) != NULL) {
		if (container->d_name[0] == '.') {
			continue;
		}
		char path[PATH_MAX];
		snprintf(path, sizeof(path), "%s/%s", ASU_APP_ROOT, container->d_name);

		DIR *apps = opendir(path);
		if (apps == NULL) {
			continue;
		}
		struct dirent *app = NULL;
		while ((app = readdir(apps)) != NULL) {
			size_t length = strlen(app->d_name);
			if (length < 5 || strcmp(app->d_name + length - 4, ".app") != 0) {
				continue;
			}
			char bundle[PATH_MAX];
			snprintf(bundle, sizeof(bundle), "%s/%s", path, app->d_name);

			struct stat info;
			if (stat(bundle, &info) != 0) {
				continue;
			}
			if (!fullPass && SeenSlot(bundle, (long) info.st_mtime) != 0) {
				continue;
			}
			total += RegisterTree(bundle, 0);
		}
		closedir(apps);
	}
	closedir(root);

	if (total > 0) {
		Log("registered %zu ad-hoc cdhash(es)", total);
	}
}

int main(int argc, char **argv) {
	(void) argc;
	(void) argv;

	Log("=== asu_trustd started (jbctl=%s) ===", JbctlPath() != NULL ? JbctlPath() : "missing");

	if (getenv("ASU_TRUSTD_ONCE") != NULL) {
		ScanOnce(true);
		return 0;
	}

	unsigned long pass = 0;
	for (;;) {
		bool fullPass = (pass % ASU_FULL_PASS_EVERY) == 0;
		ScanOnce(fullPass);
		if (fullPass) {
			Log("full pass: re-registered everything (%lu passes so far)", pass);
		}
		pass++;
		sleep(ASU_INTERVAL);
	}
	return 0;
}
