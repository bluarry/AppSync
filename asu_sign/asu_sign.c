/*
 * asu_signd — AppSync Unified payload signer.
 *
 * iOS refuses to exec an app whose main executable carries no usable code
 * directory, and the trust cache Dopamine exposes is not what gates that
 * (installd's faked signing information only covers the install-time check).
 * This daemon closes the gap after the fact: it watches the app container
 * directory and ad-hoc signs the payload of every installed app with the ldid
 * bundled at /usr/bin/asu_ldid, then registers each cdhash with the jailbreak's
 * root trust cache via libjailbreak (or jbctl when present).
 *
 * Signing is done here rather than inside the installd tweak so that it runs
 * outside installd's sandbox, and so that apps installed while the daemon was
 * not running are repaired on the next pass.
 */

#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <limits.h>
#include <stdarg.h>
#include <fcntl.h>
#include <spawn.h>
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

#define ASU_LDID ROOT_PATH("/usr/bin/asu_ldid")
#define ASU_APP_ROOT "/private/var/containers/Bundle/Application"
#define ASU_MARKER ".asu-signed"
#define ASU_LOG ROOT_PATH("/var/tmp/asu_signd.log")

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

typedef void (*TrustCacheAddFunction)(const void *cdhash, uint64_t length);
static TrustCacheAddFunction gTrustCacheAdd = NULL;

static void ResolveTrustCache(void) {
	if (gTrustCacheAdd != NULL) {
		return;
	}
	void *handle = dlopen("/var/jb/usr/lib/libjailbreak.dylib", RTLD_LAZY);
	if (handle == NULL) {
		handle = dlopen("/usr/lib/libjailbreak.dylib", RTLD_LAZY);
	}
	if (handle == NULL) {
		return;
	}
	gTrustCacheAdd = (TrustCacheAddFunction) dlsym(handle, "jbclient_root_trustcache_add_cdhash");
}

static void RegisterCdhash(const uint8_t cdhash[20]) {
	if (gTrustCacheAdd != NULL) {
		ResolveTrustCache();
	}
	if (gTrustCacheAdd != NULL) {
		gTrustCacheAdd(cdhash, 20);
		return;
	}

	// Fall back to the jbctl CLI (Dopamine) when the library is not exportable.
	char hex[41];
	for (int i = 0; i < 20; ++i) {
		snprintf(hex + i * 2, 3, "%02x", cdhash[i]);
	}

	pid_t child = 0;
	const char *arguments[] = { "/usr/bin/jbctl", "trustcache", "add", hex, NULL };
	const char *jbctlRootless[] = { "/var/jb/usr/bin/jbctl", "trustcache", "add", hex, NULL };

	int status = posix_spawn(&child, jbctlRootless[0], NULL, NULL, (char * const *) jbctlRootless, environ);
	if (status != 0) {
		status = posix_spawn(&child, arguments[0], NULL, NULL, (char * const *) arguments, environ);
	}
	if (status == 0) {
		waitpid(child, NULL, 0);
	}
}


static bool HasSuffix(const char *name, const char *suffix) {
	size_t nameLength = strlen(name);
	size_t suffixLength = strlen(suffix);
	return nameLength > suffixLength && strcmp(name + nameLength - suffixLength, suffix) == 0;
}

// Reads the first four bytes; true when they look like a Mach-O / fat image.
static bool IsMachO(const char *path) {
	int fd = open(path, O_RDONLY);
	if (fd == -1) {
		return false;
	}
	uint32_t magic = 0;
	ssize_t got = read(fd, &magic, sizeof(magic));
	close(fd);
	if (got != (ssize_t) sizeof(magic)) {
		return false;
	}
	switch (magic) {
		case 0xfeedface:   // MH_MAGIC
		case 0xfeedfacf:   // MH_MAGIC_64
		case 0xcefaedfe:   // MH_CIGAM
		case 0xcffaedfe:   // MH_CIGAM_64
		case 0xcafebabe:   // FAT_MAGIC
		case 0xbebafeca:   // FAT_CIGAM
			return true;
		default:
			return false;
	}
}

static bool ReadFile(const char *path, uint8_t **data, size_t *size) {
	FILE *file = fopen(path, "rb");
	if (file == NULL) {
		return false;
	}
	fseek(file, 0, SEEK_END);
	long length = ftell(file);
	fseek(file, 0, SEEK_SET);
	if (length <= 0) {
		fclose(file);
		return false;
	}
	*data = (uint8_t *) malloc((size_t) length);
	if (*data == NULL) {
		fclose(file);
		return false;
	}
	*size = fread(*data, 1, (size_t) length, file);
	fclose(file);
	return *size == (size_t) length;
}

// SHA-256 over the primary CodeDirectory blob, i.e. the cdhash the kernel uses.
static bool ComputeCdhash(const char *path, uint8_t cdhash[20]) {
	uint8_t *data = NULL;
	size_t size = 0;
	if (!ReadFile(path, &data, &size) || size < 32) {
		free(data);
		return false;
	}

	bool found = false;
	uint32_t magic = 0;
	memcpy(&magic, data, 4);
	if (magic != 0xfeedfacf) {
		free(data);
		return false; // thin arm64 only; fat images are handled by ldid
	}

	uint32_t ncmds = 0;
	uint32_t sizeofcmds = 0;
	memcpy(&ncmds, data + 16, 4);
	memcpy(&sizeofcmds, data + 20, 4);

	size_t walk = 0;
	uint32_t signatureOffset = 0;
	uint32_t signatureSize = 0;
	for (uint32_t i = 0; i < ncmds; ++i) {
		if (32 + walk + 8 > size) {
			break;
		}
		uint32_t cmd = 0;
		uint32_t cmdsize = 0;
		memcpy(&cmd, data + 32 + walk, 4);
		memcpy(&cmdsize, data + 32 + walk + 4, 4);
		if (cmdsize < 8) {
			break;
		}
		if (cmd == 0x1d) { // LC_CODE_SIGNATURE
			memcpy(&signatureOffset, data + 32 + walk + 8, 4);
			memcpy(&signatureSize, data + 32 + walk + 12, 4);
			found = true;
			break;
		}
		walk += cmdsize;
	}

	if (!found || signatureOffset + signatureSize > size || signatureSize < 12) {
		free(data);
		return false;
	}

	const uint8_t *super = data + signatureOffset;
	uint32_t count = 0;
	memcpy(&count, super + 8, 4);
	count = ntohl(count);

	size_t indexes = signatureOffset + 12;
	bool haveCd = false;
	for (uint32_t i = 0; i < count && indexes + 8 <= size; ++i, indexes += 8) {
		uint32_t type = ntohl(*(uint32_t *) (data + indexes));
		uint32_t offset = ntohl(*(uint32_t *) (data + indexes + 4));
		if (type != 0) {
			continue;
		}
		if (signatureOffset + offset + 8 > size) {
			break;
		}
		const uint8_t *blob = data + signatureOffset + offset;
		uint32_t length = ntohl(*(uint32_t *) (blob + 4));
		if (length < 8 || signatureOffset + offset + length > size) {
			break;
		}
		uint8_t digest[CC_SHA256_DIGEST_LENGTH];
		CC_SHA256(blob, (CC_LONG) length, digest);
		memcpy(cdhash, digest, 20);
		haveCd = true;
		break;
	}

	free(data);
	return haveCd;
}

// True when the image already carries any LC_CODE_SIGNATURE. Such images are
// left alone: Apple's own apps and published-signed apps live in the same
// container directory, and re-signing them would break them.
static bool HasCodeSignature(const char *path) {
	uint8_t *data = NULL;
	size_t size = 0;
	if (!ReadFile(path, &data, &size) || size < 32) {
		free(data);
		return false;
	}
	uint32_t magic = 0;
	memcpy(&magic, data, 4);
	if (magic != 0xfeedfacf) {
		free(data);
		return true; // not a thin arm64 image; leave it to ldid/others
	}
	uint32_t ncmds = 0;
	memcpy(&ncmds, data + 16, 4);
	bool found = false;
	size_t walk = 0;
	for (uint32_t i = 0; i < ncmds; ++i) {
		if (32 + walk + 8 > size) {
			break;
		}
		uint32_t cmd = 0;
		uint32_t cmdsize = 0;
		memcpy(&cmd, data + 32 + walk, 4);
		memcpy(&cmdsize, data + 32 + walk + 4, 4);
		if (cmdsize < 8) {
			break;
		}
		if (cmd == 0x1d) {
			found = true;
			break;
		}
		walk += cmdsize;
	}
	free(data);
	return found;
}
static bool RunLdid(const char *entitlementsPath, const char *binaryPath) {
	char signFlag[PATH_MAX];
	snprintf(signFlag, sizeof(signFlag), "-S%s", entitlementsPath);

	pid_t child = 0;
	const char *arguments[] = { ASU_LDID, signFlag, binaryPath, NULL };
	int status = posix_spawn(&child, ASU_LDID, NULL, NULL, (char * const *) arguments, environ);
	if (status != 0) {
		return false;
	}
	int waitStatus = 0;
	if (waitpid(child, &waitStatus, 0) < 0) {
		return false;
	}
	return WIFEXITED(waitStatus) && WEXITSTATUS(waitStatus) == 0;
}

static bool WriteEntitlements(const char *identifier, char *path, size_t pathLength) {
	snprintf(path, pathLength, "/var/tmp/asu_signd_ent.plist");
	FILE *file = fopen(path, "w");
	if (file == NULL) {
		return false;
	}
	fprintf(file,
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
		"<plist version=\"1.0\">\n<dict>\n"
		"\t<key>application-identifier</key>\n\t<string>%s</string>\n"
		"\t<key>keychain-access-groups</key>\n\t<array>\n\t\t<string>%s</string>\n\t\t<string>com.apple.token</string>\n\t</array>\n"
		"\t<key>get-task-allow</key>\n\t<true/>\n"
		"</dict>\n</plist>\n",
		identifier, identifier);
	fclose(file);
	return true;
}

static bool ReadBundleIdentifier(const char *bundlePath, char *identifier, size_t length) {
	char infoPath[PATH_MAX];
	snprintf(infoPath, sizeof(infoPath), "%s/Info.plist", bundlePath);

	uint8_t *data = NULL;
	size_t size = 0;
	if (!ReadFile(infoPath, &data, &size)) {
		return false;
	}

	CFDataRef cfData = CFDataCreate(NULL, data, (CFIndex) size);
	free(data);
	if (cfData == NULL) {
		return false;
	}

	CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, cfData, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(cfData);
	if (plist == NULL) {
		return false;
	}

	bool ok = false;
	if (CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
		CFStringRef value = CFDictionaryGetValue((CFDictionaryRef) plist, CFSTR("CFBundleIdentifier"));
		if (value != NULL && CFGetTypeID(value) == CFStringGetTypeID()) {
			ok = CFStringGetCString(value, identifier, (CFIndex) length, kCFStringEncodingUTF8);
		}
	}

	CFRelease(plist);
	return ok;
}

static void SignFile(const char *entitlementsPath, const char *path, size_t *signedCount, size_t *registeredCount) {
	if (!IsMachO(path)) {
		return;
	}
	chmod(path, 0755);
	if (!RunLdid(entitlementsPath, path)) {
		Log("  ldid failed: %s", path);
		return;
	}
	(*signedCount)++;

	uint8_t cdhash[20];
	if (ComputeCdhash(path, cdhash)) {
		RegisterCdhash(cdhash);
		(*registeredCount)++;
	}
}

static void SignTree(const char *entitlementsPath, const char *root, size_t *signedCount, size_t *registeredCount, int depth) {
	if (depth > 8) {
		return;
	}
	DIR *directory = opendir(root);
	if (directory == NULL) {
		return;
	}

	struct dirent *entry = NULL;
	while ((entry = readdir(directory)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
			continue;
		}
		char path[PATH_MAX];
		snprintf(path, sizeof(path), "%s/%s", root, entry->d_name);

		struct stat info;
		if (lstat(path, &info) != 0) {
			continue;
		}
		if (S_ISDIR(info.st_mode)) {
			SignTree(entitlementsPath, path, signedCount, registeredCount, depth + 1);
		} else if (S_ISREG(info.st_mode)) {
			if (HasSuffix(entry->d_name, ".plist") || HasSuffix(entry->d_name, ".dat") ||
				HasSuffix(entry->d_name, ".car") || HasSuffix(entry->d_name, ".json") ||
				HasSuffix(entry->d_name, ".png") || HasSuffix(entry->d_name, ".otf") ||
				HasSuffix(entry->d_name, ".frag") || HasSuffix(entry->d_name, ".bin") ||
				HasSuffix(entry->d_name, ".Z") || HasSuffix(entry->d_name, ".storyboardc")) {
				continue;
			}
			SignFile(entitlementsPath, path, signedCount, registeredCount);
		}
	}

	closedir(directory);
}

static bool BundleNeedsSigning(const char *bundlePath, const char *executablePath) {
	char markerPath[PATH_MAX];
	snprintf(markerPath, sizeof(markerPath), "%s/%s", bundlePath, ASU_MARKER);

	struct stat marker;
	if (stat(markerPath, &marker) != 0) {
		return true;
	}
	struct stat binary;
	if (stat(executablePath, &binary) != 0) {
		return false;
	}
	return binary.st_mtime > marker.st_mtime;
}

static void ProcessBundle(const char *bundlePath) {
	char identifier[256];
	if (!ReadBundleIdentifier(bundlePath, identifier, sizeof(identifier))) {
		return;
	}

	char executablePath[PATH_MAX];
	snprintf(executablePath, sizeof(executablePath), "%s/Runner", bundlePath);
	if (access(executablePath, F_OK) != 0) {
		// Fall back to the declared executable name.
		char plistPath[PATH_MAX];
		snprintf(plistPath, sizeof(plistPath), "%s/Info.plist", bundlePath);
		uint8_t *data = NULL;
		size_t size = 0;
		if (!ReadFile(plistPath, &data, &size)) {
			return;
		}
		CFDataRef cfData = CFDataCreate(NULL, data, (CFIndex) size);
		free(data);
		CFPropertyListRef plist = cfData ? CFPropertyListCreateWithData(NULL, cfData, kCFPropertyListImmutable, NULL, NULL) : NULL;
		if (cfData) {
			CFRelease(cfData);
		}
		if (plist == NULL) {
			return;
		}
		CFStringRef value = CFDictionaryGetValue((CFDictionaryRef) plist, CFSTR("CFBundleExecutable"));
		char name[128] = {0};
		if (value != NULL) {
			CFStringGetCString(value, name, sizeof(name), kCFStringEncodingUTF8);
		}
		CFRelease(plist);
		if (name[0] == '\0') {
			return;
		}
		snprintf(executablePath, sizeof(executablePath), "%s/%s", bundlePath, name);
	}

	if (!BundleNeedsSigning(bundlePath, executablePath)) {
		return;
	}

	if (HasCodeSignature(executablePath)) {
		return; // already signed by its publisher; do not touch it
	}

	char entitlementsPath[PATH_MAX];
	if (!WriteEntitlements(identifier, entitlementsPath, sizeof(entitlementsPath))) {
		Log("cannot write entitlements for %s", identifier);
		return;
	}

	size_t signedCount = 0;
	size_t registeredCount = 0;
	SignTree(entitlementsPath, bundlePath, &signedCount, &registeredCount, 0);
	unlink(entitlementsPath);

	if (signedCount > 0) {
		Log("%s: signed %zu image(s), registered %zu cdhash(es)", identifier, signedCount, registeredCount);
	}

	char markerPath[PATH_MAX];
	snprintf(markerPath, sizeof(markerPath), "%s/%s", bundlePath, ASU_MARKER);
	int fd = open(markerPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd != -1) {
		dprintf(fd, "%s\n", identifier);
		close(fd);
	}
}

static void ScanOnce(void) {
	const char *roots[] = { ASU_APP_ROOT, NULL };

	for (int r = 0; roots[r] != NULL; ++r) {
		DIR *root = opendir(roots[r]);
		if (root == NULL) {
			continue;
		}
		struct dirent *container = NULL;
		while ((container = readdir(root)) != NULL) {
			if (container->d_name[0] == '.') {
				continue;
			}
			char containerPath[PATH_MAX];
			snprintf(containerPath, sizeof(containerPath), "%s/%s", roots[r], container->d_name);

			DIR *apps = opendir(containerPath);
			if (apps == NULL) {
				continue;
			}
			struct dirent *app = NULL;
			while ((app = readdir(apps)) != NULL) {
				if (!HasSuffix(app->d_name, ".app")) {
					continue;
				}
				char bundlePath[PATH_MAX];
				snprintf(bundlePath, sizeof(bundlePath), "%s/%s", containerPath, app->d_name);
				ProcessBundle(bundlePath);
			}
			closedir(apps);
		}
		closedir(root);
	}
}

int main(int argc, char **argv) {
	(void) argc;
	(void) argv;

	chmod(ASU_LDID, 0755);
	Log("=== asu_signd started ===");
	ResolveTrustCache();

	bool once = getenv("ASU_SIGND_ONCE") != NULL;
	if (once) {
		ScanOnce();
		return 0;
	}

	for (;;) {
		ScanOnce();
		sleep(5);
	}

	return 0;
}
