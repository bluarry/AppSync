#include <rootless.h>

#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <errno.h>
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
// Plain /var/tmp: ROOT_PATH() would point this at the (nonexistent) /var/jb/var/tmp.
#define ASU_LOG "/var/tmp/asu_signd.log"

// launchd gives this job a small per-process memory budget (it was jetsam-killed
// with JETSAM_REASON_MEMORY_PERPROCESSLIMIT when it read whole images and
// dlopen()ed libjailbreak), so everything here streams headers only.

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

static bool ReadAt(FILE *file, long offset, void *buffer, size_t length) {
	if (offset < 0) {
		return false;
	}
	return fseek(file, offset, SEEK_SET) == 0 && fread(buffer, 1, length, file) == length;
}

static void RegisterCdhash(const uint8_t cdhash[20]) {
	char hex[41];
	for (int i = 0; i < 20; ++i) {
		snprintf(hex + i * 2, 3, "%02x", cdhash[i]);
	}

	pid_t child = 0;
	const char *rootless[] = { ROOT_PATH("/usr/bin/jbctl"), "trustcache", "add", hex, NULL };
	const char *rootful[] = { "/usr/bin/jbctl", "trustcache", "add", hex, NULL };

	if (access(rootless[0], X_OK) != 0 && access(rootful[0], X_OK) != 0) {
		return; // no jbctl on this jailbreak; the signature alone is enough
	}

	int status = posix_spawn(&child, rootless[0], NULL, NULL, (char * const *) rootless, environ);
	if (status != 0) {
		status = posix_spawn(&child, rootful[0], NULL, NULL, (char * const *) rootful, environ);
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

// Walks the load commands of a thin arm64 image, streaming only what it needs.
// Returns true when the image carries LC_CODE_SIGNATURE.
static bool HasCodeSignature(const char *path) {
	FILE *file = fopen(path, "rb");
	if (file == NULL) {
		return false;
	}

	uint32_t magic = 0;
	if (!ReadAt(file, 0, &magic, 4)) {
		fclose(file);
		return false;
	}
	if (magic != 0xfeedfacf) {
		// Not a thin arm64 image (fat/system image): leave it untouched.
		fclose(file);
		return true;
	}

	uint32_t ncmds = 0;
	if (!ReadAt(file, 16, &ncmds, 4)) {
		fclose(file);
		return false;
	}

	long walk = 32;
	bool found = false;
	for (uint32_t i = 0; i < ncmds; ++i) {
		uint32_t cmd = 0;
		uint32_t cmdsize = 0;
		if (!ReadAt(file, walk, &cmd, 4) || !ReadAt(file, walk + 4, &cmdsize, 4) || cmdsize < 8) {
			break;
		}
		if (cmd == 0x1d) {
			found = true;
			break;
		}
		walk += cmdsize;
	}

	fclose(file);
	return found;
}

// SHA-256 over the primary CodeDirectory blob (what the kernel calls the
// cdhash), reading only the signature area.
static bool ComputeCdhash(const char *path, uint8_t cdhash[20]) {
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
		if (ntohl(type) != 0) {
			continue;
		}

		uint32_t length = 0;
		if (!ReadAt(file, (long) signatureOffset + (long) ntohl(offset) + 4, &length, 4)) {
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
		bool read = ReadAt(file, (long) signatureOffset + (long) ntohl(offset), blob, length);
		if (read) {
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

static bool CopyFile(const char *from, const char *to) {
	FILE *in = fopen(from, "rb");
	if (in == NULL) {
		return false;
	}
	FILE *out = fopen(to, "wb");
	if (out == NULL) {
		fclose(in);
		return false;
	}

	char buffer[16384];
	size_t got = 0;
	bool ok = true;
	while ((got = fread(buffer, 1, sizeof(buffer), in)) > 0) {
		if (fwrite(buffer, 1, got, out) != got) {
			ok = false;
			break;
		}
	}
	if (ferror(in)) {
		ok = false;
	}

	fclose(out);
	fclose(in);
	return ok;
}
static bool RunLdid(const char *entitlementsPath, const char *binaryPath) {
	char signFlag[PATH_MAX];
	snprintf(signFlag, sizeof(signFlag), "-S%s", entitlementsPath);

	pid_t child = 0;
	const char *lsc = ASU_LDID;
	const char *arguments[] = { lsc, signFlag, binaryPath, NULL };

	// Give the child our log as stdout/stderr so ldid's own complaint is kept.
	posix_spawn_file_actions_t actions;
	posix_spawn_file_actions_init(&actions);
	int logFd = open(ASU_LOG, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (logFd >= 0) {
		posix_spawn_file_actions_adddup2(&actions, logFd, STDOUT_FILENO);
		posix_spawn_file_actions_adddup2(&actions, logFd, STDERR_FILENO);
	}

	int status = posix_spawn(&child, lsc, &actions, NULL, (char * const *) arguments, environ);
	posix_spawn_file_actions_destroy(&actions);
	if (logFd >= 0) {
		close(logFd);
	}
	if (status != 0) {
		Log("  posix_spawn(%s) failed: %d", lsc, status);
		return false;
	}
	int waitStatus = 0;
	if (waitpid(child, &waitStatus, 0) < 0) {
		Log("  waitpid failed for %s", binaryPath);
		return false;
	}
	if (!WIFEXITED(waitStatus) || WEXITSTATUS(waitStatus) != 0) {
		Log("  ldid exit status 0x%x for %s", waitStatus, binaryPath);
		return false;
	}
	return true;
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

static bool ReadBundleExecutable(const char *bundlePath, char *name, size_t length) {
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
		CFStringRef value = CFDictionaryGetValue((CFDictionaryRef) plist, CFSTR("CFBundleExecutable"));
		if (value != NULL && CFGetTypeID(value) == CFStringGetTypeID()) {
			ok = CFStringGetCString(value, name, (CFIndex) length, kCFStringEncodingUTF8);
		}
	}

	CFRelease(plist);
	return ok;
}

static void SignTree(const char *entitlementsPath, const char *root, size_t *signedCount, int depth) {
	if (depth > 8) {
		return;
	}
	DIR *directory = opendir(root);
	if (directory == NULL) {
		return;
	}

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
			SignTree(entitlementsPath, path, signedCount, depth + 1);
			continue;
		}
		if (!S_ISREG(info.st_mode)) {
			continue;
		}

		// Cheap filters first: only executable-looking files are candidates.
		if (HasSuffix(entry->d_name, ".plist") || HasSuffix(entry->d_name, ".png") ||
			HasSuffix(entry->d_name, ".car") || HasSuffix(entry->d_name, ".json") ||
			HasSuffix(entry->d_name, ".otf") || HasSuffix(entry->d_name, ".frag") ||
			HasSuffix(entry->d_name, ".bin") || HasSuffix(entry->d_name, ".dat") ||
			HasSuffix(entry->d_name, ".Z") || HasSuffix(entry->d_name, ".strings") ||
			HasSuffix(entry->d_name, ".nib") || HasSuffix(entry->d_name, ".storyboardc") ||
			HasSuffix(entry->d_name, ".xcprivacy") || HasSuffix(entry->d_name, ".modulemap") ||
			HasSuffix(entry->d_name, ".h")) {
			continue;
		}

		if (HasCodeSignature(path)) {
			chmod(path, 0755);
			continue; // already signed by its publisher
		}

		// ldid creates its temporary file next to the target, which a launchd
		// daemon cannot do inside the app container. Sign a copy in /var/tmp and
		// move the signed bytes back instead.
		char scratch[PATH_MAX];
		snprintf(scratch, sizeof(scratch), "/var/tmp/asu_sign_%d.bin", getpid());
		bool signedOk = false;
		if (!CopyFile(path, scratch)) {
			Log("  copy-out failed (errno=%d): %s", errno, path);
		} else {
			if (!RunLdid(entitlementsPath, scratch)) {
				Log("  ldid failed on the scratch copy: %s", path);
			} else if (!CopyFile(scratch, path)) {
				Log("  copy-back failed (errno=%d): %s", errno, path);
			} else {
				signedOk = true;
			}
			unlink(scratch);
		}
		if (!signedOk) {
			continue;
		}
		chmod(path, 0755);
		(*signedCount)++;

		uint8_t cdhash[20];
		if (ComputeCdhash(path, cdhash)) {
			RegisterCdhash(cdhash);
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

	char executable[128];
	if (!ReadBundleExecutable(bundlePath, executable, sizeof(executable))) {
		return;
	}

	char executablePath[PATH_MAX];
	snprintf(executablePath, sizeof(executablePath), "%s/%s", bundlePath, executable);

	if (!BundleNeedsSigning(bundlePath, executablePath)) {
		return;
	}
	if (HasCodeSignature(executablePath)) {
		return; // signed by its publisher: never touch it
	}

	char entitlementsPath[PATH_MAX];
	if (!WriteEntitlements(identifier, entitlementsPath, sizeof(entitlementsPath))) {
		Log("cannot write entitlements for %s", identifier);
		return;
	}

	size_t signedCount = 0;
	SignTree(entitlementsPath, bundlePath, &signedCount, 0);
	unlink(entitlementsPath);

	if (signedCount > 0) {
		Log("%s: signed %zu image(s)", identifier, signedCount);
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
	DIR *root = opendir(ASU_APP_ROOT);
	if (root == NULL) {
		return;
	}
	struct dirent *container = NULL;
	while ((container = readdir(root)) != NULL) {
		if (container->d_name[0] == '.') {
			continue;
		}
		char containerPath[PATH_MAX];
		snprintf(containerPath, sizeof(containerPath), "%s/%s", ASU_APP_ROOT, container->d_name);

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

int main(int argc, char **argv) {
	(void) argc;
	(void) argv;

	chmod(ASU_LDID, 0755);
	// Whether this job may write into app containers decides if signing can
	// work at all; log it once at startup so the answer is in the log file.
	{
		int probe = open("/private/var/containers/Bundle/Application", O_RDONLY);
		Log("container root readable: %d (errno=%d)", probe, probe == -1 ? errno : 0);
		if (probe != -1) {
			close(probe);
		}
	}
	Log("=== asu_signd started (ldid=%s, jbctl=%s) ===", ASU_LDID, ROOT_PATH("/usr/bin/jbctl"));

	if (getenv("ASU_SIGND_ONCE") != NULL) {
		ScanOnce();
		return 0;
	}

	for (;;) {
		ScanOnce();
		sleep(5);
	}

	return 0;
}
