/*
 * Minimal in-process ad-hoc code signer.
 *
 * This exists so AppSync Unified can make an installed payload executable
 * without depending on an `ldid` binary being present in the jailbreak
 * bootstrap. The structure it produces is the same one `ldid -S` produces and
 * that the kernel accepts for ad-hoc signed code:
 *
 *   __LINKEDIT                                                    EOF
 *   |                                                              |
 *   ...  data  ...  [padding]  <embedded signature SuperBlob>
 *
 * The SuperBlob holds a SHA-256 CodeDirectory (code page hashes + one special
 * slot of entitlements) and the entitlements blob itself.
 *
 * Layout notes (all offsets inside the CodeDirectory blob are relative to the
 * blob start, i.e. they include its 8-byte Blob header, exactly like ldid):
 *
 *   Blob header | CodeDirectory | identifier\0 | special hashes | code hashes
 *
 * Special slot N is stored at hashOffset - N * hashSize, so the entitlements
 * hash sits immediately before the first code page hash.
 */

#include "signer.h"

#include <CommonCrypto/CommonDigest.h>

#include <fcntl.h>
#include <mach-o/loader.h>
#include <mach/machine.h>
#include <mach/vm_prot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <string>
#include <vector>

namespace {

struct Blob {
	uint32_t magic;
	uint32_t length;
} __attribute__((packed));

struct BlobIndex {
	uint32_t type;
	uint32_t offset;
} __attribute__((packed));

struct SuperBlob {
	struct Blob blob;
	uint32_t count;
	struct BlobIndex index[];
} __attribute__((packed));

// version 0x20400
struct CodeDirectory {
	uint32_t version;
	uint32_t flags;
	uint32_t hashOffset;
	uint32_t identOffset;
	uint32_t nSpecialSlots;
	uint32_t nCodeSlots;
	uint32_t codeLimit;
	uint8_t hashSize;
	uint8_t hashType;
	uint8_t platform;
	uint8_t pageSize;
	uint32_t spare2;
	uint32_t scatterOffset;
	uint32_t teamIDOffset;
	uint32_t spare3;
	uint64_t codeLimit64;
	uint64_t execSegBase;
	uint64_t execSegLimit;
	uint64_t execSegFlags;
} __attribute__((packed));

const uint32_t kMagicEmbeddedSignature = 0xfade0cc0;
const uint32_t kMagicCodeDirectory = 0xfade0c02;
const uint32_t kMagicEmbeddedEntitlements = 0xfade7171;

const uint32_t kSlotCodeDirectory = 0;
const uint32_t kSlotRequirements = 2;
const uint32_t kSlotEntitlements = 5;
const uint32_t kMagicRequirements = 0xfade0c00;
const uint32_t kMagicRequirement = 0xfade0c01;

const uint32_t kPageShift = 12;
const size_t kPageSize = 1 << kPageShift;

const uint8_t kHashTypeSHA256 = 2;
const size_t kHashSize = CC_SHA256_DIGEST_LENGTH;

// ldid's kSecCodeExecSeg* bits, which end up in the CodeDirectory.
const uint32_t kCodeSignatureAdhoc = 0x0002;
const uint64_t kExecSegMainBinary = 0x001;
const uint64_t kExecSegAllowUnsigned = 0x010;

size_t AlignUp(size_t value, size_t alignment) {
	return (value + alignment - 1) & ~(alignment - 1);
}

bool ReadFile(const char *path, std::vector<uint8_t> &contents, struct stat &info) {
	int fd = open(path, O_RDONLY);
	if (fd == -1) {
		return false;
	}
	if (fstat(fd, &info) != 0 || info.st_size <= 0) {
		close(fd);
		return false;
	}

	contents.resize((size_t) info.st_size);
	size_t total = 0;
	while (total < contents.size()) {
		ssize_t got = read(fd, contents.data() + total, contents.size() - total);
		if (got <= 0) {
			close(fd);
			return false;
		}
		total += (size_t) got;
	}

	close(fd);
	return true;
}

bool WriteFileAtomically(const char *path, const std::vector<uint8_t> &contents, const struct stat &originalInfo) {
	std::string temporary(path);
	temporary += ".asu-signing";

	int fd = open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (fd == -1) {
		return false;
	}

	size_t total = 0;
	while (total < contents.size()) {
		ssize_t put = write(fd, contents.data() + total, contents.size() - total);
		if (put <= 0) {
			close(fd);
			unlink(temporary.c_str());
			return false;
		}
		total += (size_t) put;
	}

	fchmod(fd, originalInfo.st_mode & 07777);
	if (close(fd) != 0) {
		unlink(temporary.c_str());
		return false;
	}

	if (rename(temporary.c_str(), path) != 0) {
		unlink(temporary.c_str());
		return false;
	}

	return true;
}

void Write32(std::vector<uint8_t> &buffer, size_t offset, uint32_t value) {
	memcpy(buffer.data() + offset, &value, sizeof(value));
}

void Write64(std::vector<uint8_t> &buffer, size_t offset, uint64_t value) {
	memcpy(buffer.data() + offset, &value, sizeof(value));
}

// Code signature blobs are stored big-endian (Apple's own signatures are, and
// every reader — cs_blobs.h here, libmis, the kernel — applies ntohl), even
// though the Mach-O around them is little-endian.
uint32_t Swap32(uint32_t value) {
	return ((value & 0x000000ffu) << 24) | ((value & 0x0000ff00u) << 8) | ((value & 0x00ff0000u) >> 8) | ((value & 0xff000000u) >> 24);
}

uint64_t Swap64(uint64_t value) {
	return ((uint64_t) Swap32((uint32_t) (value & 0xffffffffu)) << 32) | Swap32((uint32_t) (value >> 32));
}

void Write32BE(std::vector<uint8_t> &buffer, size_t offset, uint32_t value) {
	Write32(buffer, offset, Swap32(value));
}

} // namespace

bool asuAdhocSignMachO(const char *path, const char *identifier, const char *entitlementsXml, size_t entitlementsLength) {
	if (path == NULL || identifier == NULL) {
		return false;
	}

	std::vector<uint8_t> original;
	struct stat info;
	if (!ReadFile(path, original, info)) {
		return false;
	}

	const size_t size = original.size();
	if (size < sizeof(struct mach_header)) {
		return false;
	}

	uint32_t magic = 0;
	memcpy(&magic, original.data(), sizeof(magic));

	const bool bits64 = (magic == MH_MAGIC_64);
	if (!bits64 && magic != MH_MAGIC) {
		// Big-endian images and fat/universal files are out of scope: iOS app
		// payloads are thin little-endian arm/arm64.
		return false;
	}

	const size_t headerSize = bits64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header);
	if (size < headerSize) {
		return false;
	}

	uint32_t ncmds = 0;
	uint32_t sizeofcmds = 0;
	uint32_t filetype = 0;
	if (bits64) {
		const struct mach_header_64 *header = (const struct mach_header_64 *) original.data();
		ncmds = header->ncmds;
		sizeofcmds = header->sizeofcmds;
		filetype = header->filetype;
	} else {
		const struct mach_header *header = (const struct mach_header *) original.data();
		ncmds = header->ncmds;
		sizeofcmds = header->sizeofcmds;
		filetype = header->filetype;
	}

	if (headerSize + (size_t) sizeofcmds > size) {
		return false;
	}

	const uint8_t *commands = original.data() + headerSize;

	std::vector<size_t> commandOffsets;
	commandOffsets.reserve(ncmds);

	bool hasCodeSignature = false;
	uint32_t codeSignatureDataOffset = 0;

	bool hasSymtab = false;
	uint32_t symtabStringOffset = 0;
	uint32_t symtabStringSize = 0;

	size_t executableStart = SIZE_MAX;
	size_t executableEnd = 0;
	size_t firstContentOffset = SIZE_MAX;

	size_t walked = 0;
	for (uint32_t index = 0; index < ncmds; ++index) {
		if (walked + sizeof(struct load_command) > (size_t) sizeofcmds) {
			return false;
		}

		const struct load_command *command = (const struct load_command *) (commands + walked);
		if (command->cmdsize < sizeof(struct load_command) || walked + command->cmdsize > (size_t) sizeofcmds) {
			return false;
		}

		commandOffsets.push_back(walked);

		switch (command->cmd) {
			case LC_CODE_SIGNATURE: {
				hasCodeSignature = true;
				codeSignatureDataOffset = ((const struct linkedit_data_command *) command)->dataoff;
			} break;

			case LC_SYMTAB: {
				const struct symtab_command *symtab = (const struct symtab_command *) command;
				hasSymtab = true;
				symtabStringOffset = symtab->stroff;
				symtabStringSize = symtab->strsize;
			} break;

			case LC_SEGMENT: {
				const struct segment_command *segment = (const struct segment_command *) command;
				if ((segment->initprot & VM_PROT_EXECUTE) != 0 && segment->filesize != 0) {
					size_t begin = segment->fileoff;
					size_t end = begin + segment->filesize;
					if (begin < executableStart) {
						executableStart = begin;
					}
					if (end > executableEnd) {
						executableEnd = end;
					}
				}
				size_t sections = segment->nsects;
				const uint8_t *base = (const uint8_t *) (segment + 1);
				for (size_t section = 0; section < sections; ++section) {
					const struct section *entry = (const struct section *) (base + section * sizeof(struct section));
					if (entry->offset != 0 && (size_t) entry->offset < firstContentOffset) {
						firstContentOffset = entry->offset;
					}
				}
			} break;

			case LC_SEGMENT_64: {
				const struct segment_command_64 *segment = (const struct segment_command_64 *) command;
				if ((segment->initprot & VM_PROT_EXECUTE) != 0 && segment->filesize != 0) {
					size_t begin = (size_t) segment->fileoff;
					size_t end = begin + (size_t) segment->filesize;
					if (begin < executableStart) {
						executableStart = begin;
					}
					if (end > executableEnd) {
						executableEnd = end;
					}
				}
				size_t sections = segment->nsects;
				const uint8_t *base = (const uint8_t *) (segment + 1);
				for (size_t section = 0; section < sections; ++section) {
					const struct section_64 *entry = (const struct section_64 *) (base + section * sizeof(struct section_64));
					if (entry->offset != 0 && (size_t) entry->offset < firstContentOffset) {
						firstContentOffset = entry->offset;
					}
				}
			} break;

			default:
				break;
		}

		walked += command->cmdsize;
	}

	// Truncate whatever trailing slop follows the real content (an existing
	// signature, or the padding that preceded it).
	size_t contentSize = size;
	if (hasCodeSignature && codeSignatureDataOffset <= size) {
		contentSize = codeSignatureDataOffset;
	}
	if (hasSymtab && (symtabStringOffset != 0 || symtabStringSize != 0)) {
		size_t symbolEnd = (size_t) symtabStringOffset + symtabStringSize;
		if (symbolEnd <= contentSize && symbolEnd + 0x10 >= contentSize) {
			contentSize = symbolEnd;
		}
	}

	const size_t limit = AlignUp(contentSize, 0x10);
	const uint32_t codeSlots = (uint32_t) ((limit + kPageSize - 1) / kPageSize);
	const uint32_t specialSlots = kSlotEntitlements;
	const size_t identifierLength = strlen(identifier) + 1;

	const size_t codeDirectoryBlobSize = sizeof(struct Blob) + sizeof(struct CodeDirectory) + identifierLength
		+ (size_t) specialSlots * kHashSize + (size_t) codeSlots * kHashSize;
	// A designated requirement as a "true" expression: iOS expects the slot to
	// be present, and the kernel does not evaluate it for ad-hoc code.
	const size_t requirementBlobSize = sizeof(struct Blob) + 2 * sizeof(uint32_t);
	const size_t requirementsBlobSize = sizeof(struct SuperBlob) + sizeof(struct BlobIndex) + requirementBlobSize;
	const size_t entitlementsBlobSize = entitlementsXml == NULL ? 0 : sizeof(struct Blob) + entitlementsLength;
	const size_t indexCount = entitlementsXml == NULL ? 2 : 3;
	const size_t superBlobSize = sizeof(struct SuperBlob) + indexCount * sizeof(struct BlobIndex)
		+ codeDirectoryBlobSize + requirementsBlobSize + entitlementsBlobSize;
	const size_t signatureSize = AlignUp(superBlobSize, 0x10);

	// Rebuild the load command list: drop any LC_CODE_SIGNATURE, make __LINKEDIT
	// cover the appended signature, then add the fresh LC_CODE_SIGNATURE.
	std::vector<uint8_t> newCommands;
	newCommands.reserve(sizeofcmds + sizeof(struct linkedit_data_command));

	for (size_t offset : commandOffsets) {
		const struct load_command *command = (const struct load_command *) (commands + offset);
		if (command->cmd == LC_CODE_SIGNATURE) {
			continue;
		}

		size_t commandStart = newCommands.size();
		newCommands.resize(commandStart + command->cmdsize);
		memcpy(newCommands.data() + commandStart, command, command->cmdsize);

		char segmentName[17] = {0};

		if (command->cmd == LC_SEGMENT) {
			struct segment_command *segment = (struct segment_command *) (newCommands.data() + commandStart);
			memcpy(segmentName, segment->segname, 16);
			if (strncmp(segmentName, "__LINKEDIT", 16) == 0) {
				uint64_t fileOffset = segment->fileoff;
				uint64_t newFileSize = (uint64_t) (limit + signatureSize) - fileOffset;
				uint64_t newVmSize = (uint64_t) AlignUp((size_t) newFileSize, (size_t) (1u << 14));
				Write32(newCommands, commandStart + offsetof(struct segment_command, filesize), (uint32_t) newFileSize);
				Write32(newCommands, commandStart + offsetof(struct segment_command, vmsize), (uint32_t) newVmSize);
			}
		} else if (command->cmd == LC_SEGMENT_64) {
			struct segment_command_64 *segment = (struct segment_command_64 *) (newCommands.data() + commandStart);
			memcpy(segmentName, segment->segname, 16);
			if (strncmp(segmentName, "__LINKEDIT", 16) == 0) {
				uint64_t fileOffset = segment->fileoff;
				uint64_t newFileSize = (uint64_t) (limit + signatureSize) - fileOffset;
				uint64_t newVmSize = (uint64_t) AlignUp((size_t) newFileSize, (size_t) (1u << 14));
				Write64(newCommands, commandStart + offsetof(struct segment_command_64, filesize), newFileSize);
				Write64(newCommands, commandStart + offsetof(struct segment_command_64, vmsize), newVmSize);
			}
		}
	}

	{
		struct linkedit_data_command signatureCommand;
		memset(&signatureCommand, 0, sizeof(signatureCommand));
		signatureCommand.cmd = LC_CODE_SIGNATURE;
		signatureCommand.cmdsize = sizeof(signatureCommand);
		signatureCommand.dataoff = (uint32_t) limit;
		signatureCommand.datasize = (uint32_t) signatureSize;

		size_t commandStart = newCommands.size();
		newCommands.resize(commandStart + sizeof(signatureCommand));
		memcpy(newCommands.data() + commandStart, &signatureCommand, sizeof(signatureCommand));
	}

	uint32_t newCommandCount = 0;
	{
		size_t walk = 0;
		while (walk < newCommands.size()) {
			const struct load_command *command = (const struct load_command *) (newCommands.data() + walk);
			if (command->cmdsize < sizeof(struct load_command)) {
				return false;
			}
			newCommandCount++;
			walk += command->cmdsize;
		}
		if (walk != newCommands.size()) {
			return false;
		}
	}

	const size_t newCommandAreaEnd = headerSize + newCommands.size();
	if (newCommandAreaEnd > contentSize) {
		return false;
	}
	if (firstContentOffset != SIZE_MAX && newCommandAreaEnd > firstContentOffset) {
		// Growing the load commands would overwrite section data.
		fprintf(stderr, "asu: not enough header padding in %s for LC_CODE_SIGNATURE\n", path);
		return false;
	}

	// Assemble the finished image.
	std::vector<uint8_t> output;
	output.reserve(limit + signatureSize);

	// mach_header_64 already carries the trailing `reserved` word, so no extra
	// padding is needed here (unlike ldid, which writes a 28-byte mach_header
	// and pads it out to 32).
	if (bits64) {
		struct mach_header_64 header;
		memcpy(&header, original.data(), sizeof(header));
		header.ncmds = newCommandCount;
		header.sizeofcmds = (uint32_t) newCommands.size();
		output.insert(output.end(), (const uint8_t *) &header, (const uint8_t *) &header + sizeof(header));
	} else {
		struct mach_header header;
		memcpy(&header, original.data(), sizeof(header));
		header.ncmds = newCommandCount;
		header.sizeofcmds = (uint32_t) newCommands.size();
		output.insert(output.end(), (const uint8_t *) &header, (const uint8_t *) &header + sizeof(header));
	}

	output.insert(output.end(), newCommands.begin(), newCommands.end());

	// Keep the original command area size so the data that follows stays put.
	const size_t originalCommandAreaEnd = headerSize + (size_t) sizeofcmds;
	if (output.size() < originalCommandAreaEnd) {
		output.resize(originalCommandAreaEnd, 0);
	}

	output.insert(output.end(), original.begin() + (long) output.size(), original.begin() + (long) contentSize);
	if (output.size() != contentSize) {
		return false;
	}
	output.resize(limit, 0);

	const size_t signatureOffset = output.size();
	output.resize(limit + signatureSize, 0);

	uint8_t *signature = output.data() + signatureOffset;
	memset(signature, 0, signatureSize);

	// --- SuperBlob header --------------------------------------------------
	Write32BE(output, signatureOffset + offsetof(struct SuperBlob, blob.magic), kMagicEmbeddedSignature);
	Write32BE(output, signatureOffset + offsetof(struct SuperBlob, blob.length), (uint32_t) superBlobSize);
	Write32BE(output, signatureOffset + offsetof(struct SuperBlob, count), (uint32_t) indexCount);

	const size_t indexesOffset = signatureOffset + sizeof(struct SuperBlob);
	const size_t firstBlobOffset = indexesOffset + indexCount * sizeof(struct BlobIndex);

	const size_t codeDirectoryOffset = firstBlobOffset;
	const size_t requirementsOffset = codeDirectoryOffset + codeDirectoryBlobSize;
	const size_t entitlementsOffset = requirementsOffset + requirementsBlobSize;

	Write32BE(output, indexesOffset + offsetof(struct BlobIndex, type), kSlotCodeDirectory);
	Write32BE(output, indexesOffset + offsetof(struct BlobIndex, offset), (uint32_t) (codeDirectoryOffset - signatureOffset));

	const size_t requirementsIndex = indexesOffset + sizeof(struct BlobIndex);
	Write32BE(output, requirementsIndex + offsetof(struct BlobIndex, type), kSlotRequirements);
	Write32BE(output, requirementsIndex + offsetof(struct BlobIndex, offset), (uint32_t) (requirementsOffset - signatureOffset));

	if (entitlementsXml != NULL) {
		const size_t entitlementsIndex = requirementsIndex + sizeof(struct BlobIndex);
		Write32BE(output, entitlementsIndex + offsetof(struct BlobIndex, type), kSlotEntitlements);
		Write32BE(output, entitlementsIndex + offsetof(struct BlobIndex, offset), (uint32_t) (entitlementsOffset - signatureOffset));
	}

	// --- entitlements blob -------------------------------------------------
	if (entitlementsXml != NULL) {
		Write32BE(output, entitlementsOffset + offsetof(struct Blob, magic), kMagicEmbeddedEntitlements);
		Write32BE(output, entitlementsOffset + offsetof(struct Blob, length), (uint32_t) entitlementsBlobSize);
		memcpy(output.data() + entitlementsOffset + sizeof(struct Blob), entitlementsXml, entitlementsLength);
	}

	// --- CodeDirectory -----------------------------------------------------
	const size_t codeDirectoryStructOffset = codeDirectoryOffset + sizeof(struct Blob);
	const size_t identifierOffset = codeDirectoryStructOffset + sizeof(struct CodeDirectory);
	const size_t specialHashesOffset = identifierOffset + identifierLength;
	const size_t codeHashesOffset = specialHashesOffset + (size_t) specialSlots * kHashSize;

	Write32BE(output, codeDirectoryOffset + offsetof(struct Blob, magic), kMagicCodeDirectory);
	Write32BE(output, codeDirectoryOffset + offsetof(struct Blob, length), (uint32_t) codeDirectoryBlobSize);

	std::vector<uint8_t> directory(sizeof(struct CodeDirectory), 0);
	struct CodeDirectory *fields = (struct CodeDirectory *) directory.data();
	fields->version = Swap32(0x00020400);
	fields->flags = Swap32(0);
	fields->hashOffset = Swap32((uint32_t) (codeHashesOffset - codeDirectoryOffset));
	fields->identOffset = Swap32((uint32_t) (identifierOffset - codeDirectoryOffset));
	fields->nSpecialSlots = Swap32(specialSlots);
	fields->nCodeSlots = Swap32(codeSlots);
	fields->codeLimit = Swap32((uint32_t) (limit > UINT32_MAX ? UINT32_MAX : limit));
	fields->hashSize = (uint8_t) kHashSize;
	fields->hashType = kHashTypeSHA256;
	fields->platform = 0;
	fields->pageSize = (uint8_t) kPageShift;
	fields->spare2 = Swap32(0);
	fields->scatterOffset = Swap32(0);
	fields->teamIDOffset = Swap32(0);
	fields->spare3 = Swap32(0);
	fields->codeLimit64 = Swap64(0);
	fields->execSegBase = Swap64((uint64_t) (executableStart == SIZE_MAX ? 0 : executableStart));
	fields->execSegLimit = Swap64((uint64_t) (executableEnd > executableStart ? executableEnd - executableStart : 0));
	fields->execSegFlags = Swap64(0);

	memcpy(output.data() + codeDirectoryStructOffset, directory.data(), directory.size());
	memcpy(output.data() + identifierOffset, identifier, identifierLength);

	// --- requirements blob -------------------------------------------------
	{
		// CSMAGIC_REQUIREMENTS { CSMAGIC_REQUIREMENT { exprForm, opTrue } }
		Write32BE(output, requirementsOffset + offsetof(struct Blob, magic), kMagicRequirements);
		Write32BE(output, requirementsOffset + offsetof(struct Blob, length), (uint32_t) requirementsBlobSize);
		Write32BE(output, requirementsOffset + offsetof(struct SuperBlob, count), 1);

		const size_t requirementsIndex = requirementsOffset + sizeof(struct SuperBlob);
		Write32BE(output, requirementsIndex + offsetof(struct BlobIndex, type), 3);
		Write32BE(output, requirementsIndex + offsetof(struct BlobIndex, offset), (uint32_t) (sizeof(struct SuperBlob) + sizeof(struct BlobIndex)));

		const size_t requirementOffset = requirementsOffset + sizeof(struct SuperBlob) + sizeof(struct BlobIndex);
		Write32BE(output, requirementOffset + offsetof(struct Blob, magic), kMagicRequirement);
		Write32BE(output, requirementOffset + offsetof(struct Blob, length), (uint32_t) requirementBlobSize);
		Write32BE(output, requirementOffset + sizeof(struct Blob), 1);        // exprForm
		Write32BE(output, requirementOffset + sizeof(struct Blob) + 4, 1);    // opTrue

		uint8_t digest[kHashSize];
		CC_SHA256(output.data() + requirementsOffset, (CC_LONG) requirementsBlobSize, digest);
		memcpy(output.data() + codeHashesOffset - (size_t) kSlotRequirements * kHashSize, digest, kHashSize);
	}

	// Special slot 5: hash of the entitlements blob, stored before the code
	// hashes exactly like ldid places it.
	if (entitlementsXml != NULL) {
		uint8_t digest[kHashSize];
		CC_SHA256(output.data() + entitlementsOffset, (CC_LONG) entitlementsBlobSize, digest);
		memcpy(output.data() + codeHashesOffset - (size_t) kSlotEntitlements * kHashSize, digest, kHashSize);
	}

	// Code page hashes cover [0, limit), i.e. everything but the signature.
	for (uint32_t page = 0; page < codeSlots; ++page) {
		const size_t pageOffset = (size_t) page * kPageSize;
		const size_t pageLength = std::min(kPageSize, limit - pageOffset);
		uint8_t digest[kHashSize];
		CC_SHA256(output.data() + pageOffset, (CC_LONG) pageLength, digest);
		memcpy(output.data() + codeHashesOffset + (size_t) page * kHashSize, digest, kHashSize);
	}

	if (!WriteFileAtomically(path, output, info)) {
		fprintf(stderr, "asu: could not write the signed image back to %s\n", path);
		return false;
	}

#ifdef ASU_SIGNER_DEBUG
	fprintf(stderr,
		"asu-debug: size=%zu limit=%zu sigOffset=%zu sigSize=%zu super=%zu cd=%zu ent=%zu codeSlots=%u\n",
		output.size(), limit, signatureOffset, signatureSize, superBlobSize,
		codeDirectoryBlobSize, entitlementsBlobSize, codeSlots);
	{
		uint32_t magicAt = 0;
		memcpy(&magicAt, output.data() + signatureOffset, sizeof(magicAt));
		fprintf(stderr, "asu-debug: magic@signature=%08x (expected %08x) ncmds=%u sizeofcmds=%u\n",
			magicAt, kMagicEmbeddedSignature, newCommandCount, (unsigned) newCommands.size());
	}
#endif

	return true;
}
