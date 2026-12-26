//
//  kern_mach.cpp
//  KernelCommon
//
//  Certain parts of code are the subject of
//   copyright © 2011, 2012, 2013, 2014 fG!, reverser@put.as - http://reverse.put.as
//  Copyright © 2016 vit9696. All rights reserved.
//

#include <Headers/kern_config.hpp>
#include <Headers/kern_compat.hpp>
#include <PrivateHeaders/kern_config.hpp>
#include <Headers/kern_mach.hpp>
// the Mach-O reading is implemented in Rust (LiluMachCoreRust)
#include "kern_mach_core.h"
#ifdef LILU_COMPRESSION_SUPPORT
#include <Headers/kern_compression.hpp>
#endif /* LILU_COMPRESSION_SUPPORT */
#include <Headers/kern_file.hpp>
#include <Headers/kern_util.hpp>

#include <sys/malloc.h>
#include <sys/types.h>
#include <sys/vnode.h>
#include <sys/disk.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/vm_param.h>
#include <i386/proc_reg.h>
#include <kern/thread.h>
#include <libkern/c++/OSUnserialize.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSNumber.h>

/**
 *  Kernel and kexts are of the same word size as we are
 */
static constexpr bool Image64 {sizeof(void *) == sizeof(uint64_t)};

// The structures are shared with Rust, whichever alignment uint64_t has
static_assert(sizeof(lilu_mach_header_info) == 48 && sizeof(lilu_mach_section) == 40, "Rust ABI mismatch");

/**
 *  Check that size bytes at ptr do not go past end. Unlike a comparison of ptr + size, this cannot overflow.
 */
static inline bool fitsBuffer(const void *ptr, uint64_t size, const uint8_t *end) {
	auto p = static_cast<const uint8_t *>(ptr);
	return p <= end && size <= static_cast<uint64_t>(end - p);
}

kern_return_t MachInfo::init(const char * const paths[], size_t num, MachInfo *prelink, bool fsfallback) {
	kern_return_t error = KERN_FAILURE;

	allow_decompress = ADDPR(config).allowDecompress;

	// Attempt to load directly from the filesystem
	(void)fsfallback;

	// Use in-memory init on modern operating systems when launched in KC mode.
	error = initFromMemory();
	if (kernel_collection && (num == 0 || strstr(paths[0], ".kext") != NULL))
		return error;

#if defined (__x86_64__)
	// Check if we have a proper credential, prevents a race-condition panic on 10.11.4 Beta
	// When calling kauth_cred_get() for the current_thread.
	//TODO: Try to find a better solution...
	if (!kernproc || !current_thread() || !vfs_context_current() || !vfs_context_ucred(vfs_context_current())) {
		SYSLOG("mach", "current context has no credential, it's too early %d %d %d %d",
			   !kernproc, !current_thread(), !vfs_context_current(), !vfs_context_ucred(vfs_context_current()));
		return error;
	}
#endif

	//TODO: There still is a chance of booting with outdated prelink cache, so we cannot optimise it currently.
	// We are fine to detect prelinked usage (#27), but prelinked may not contain certain kexts and even more
	// it may contain different kexts (#30). In theory we should be able to compare _PrelinkInterfaceUUID with
	// LC_UUID like OSKext::registerIdentifier does, but this would overcomplicate the logic with no practical
	// performance gain.
	// For this reason we always try to read the kext from the filesystem and if we failed, then we fallback
	// to prelinked. This does not solve the main problem of distinguishing kexts, but the only practical cases
	// of our failure are missing kexts in both places and AirPort drivers in installer/recovery only present
	// in prelinked. For this reason we are fine.
	if (!sym_buf)
		error = initFromFileSystem(paths, num);

	// Attempt to get linkedit from prelink
	if (!sym_buf)
		error = initFromPrelinked(prelink);

	return error;
}

void MachInfo::deinit() {
	freeFileBufferResources();

	if (sym_buf) {
		if (!sym_buf_ro)
			Buffer::deleter(sym_buf);
		sym_buf = nullptr;
	}
}

kern_return_t MachInfo::initFromMemory() {
	// Before 11.0 __LINKEDIT is dropped from memory unless keepsyms=1 argument is specified.
	// With 11.0 this is the same for the boot kernel collection (KC), OpenCore has DisableLinkeditJettison quirk for it.
	// See areBootSymbolsAvailable, OSKext::removeKextBootstrap and OSKext::jettisonLinkeditSegment.
	if (getKernelVersion() < KernelVersion::BigSur)
		return KERN_FAILURE;

	// We can still launch macOS 11 with prelinkedkernel, in which case memory init will not be available.
	findKernelBase();
	DBGLOG_COND(isKernel, "mach", "memory init mode - %d", kernel_collection);
	if (!kernel_collection)
		return KERN_FAILURE;

	return KERN_SUCCESS;
}

kern_return_t MachInfo::initFromPrelinked(MachInfo *prelink) {
	kern_return_t error = KERN_FAILURE;

	// Attempt to get linkedit from prelink
	if (prelink && objectId) {
		bool missing = false;
		// the filesystem lookup may have left its decompressed image
		if (file_buf) Buffer::deleter(file_buf);
		file_buf = prelink->findImage(objectId, file_buf_size, prelink_vmaddr, missing);

		if (file_buf && file_buf_size >= HeaderSize) {
			processMachHeader(file_buf);
			if (sym_fileoff && symboltable_fileoff) {
				if (loadUUID(file_buf)) {
					// read linkedit from prelink
					error = readSymbols(NULLVP, nullptr);
					if (error == KERN_SUCCESS) {
						// for prelinked kexts assume that we have slide (this is true for modern os)
						prelink_slid = true;
					} else {
						SYSLOG("mach", "could not read the linkedit segment from prelink");
					}
				} else {
					SYSLOG("mach", "failed to get prelinked uuid");
				}
			} else {
				SYSLOG("mach", "couldn't find the necessary mach segments or sections in prelink (linkedit %llX, sym %X)",
					   sym_fileoff, symboltable_fileoff);
			}
		} else {
			DBGLOG("mach", "unable to load missing %d image %s from prelink", missing, objectId);
		}

		file_buf = nullptr;
	}

	return error;
}

kern_return_t MachInfo::initFromFileSystem(const char * const paths[], size_t num) {
	kern_return_t error = KERN_FAILURE;

	// Allocate some data for header
	auto machHeader = Buffer::create<uint8_t>(HeaderSize);
	if (!machHeader) {
		SYSLOG("mach", "can't allocate header memory.");
		return error;
	}

	vnode_t vnode = NULLVP;
	vfs_context_t ctxt = vfs_context_create(nullptr);
	if (!ctxt) {
		SYSLOG("mach", "can't allocate vfs context.");
		Buffer::deleter(machHeader);
		return error;
	}
	bool found = false;
	// Starting with 10.10 macOS supports kcsuffix that may be appended to processes, kernels, and kexts
	char suffix[32] {};
	size_t suffixnum = getKernelVersion() >= KernelVersion::Yosemite && lilu_get_boot_args("kcsuffix", suffix, sizeof(suffix)) ? 2 : 0;

	for (size_t i = 0; i < num && !found; i++) {
		auto pathlen = static_cast<uint32_t>(strlen(paths[i]));
		if (pathlen == 0 || pathlen >= PATH_MAX) {
			SYSLOG("mach", "invalid path for mach info %s", paths[i]);
			continue;
		}

		for (size_t j = 0; j <= suffixnum; j++) {
			auto path = paths[i];
			char tmppath[PATH_MAX];
			// Prefer the suffixed version if available and fallback to unsuffixed otherwise.
			if (j != suffixnum) {
				// Kexts(?) may use _ for suffixes e.g. IOPCIFamily_development.
				snprintf(tmppath, sizeof(tmppath), "%s%c%s", path, j == 0 ? '.' : '_', suffix);
				path = tmppath;
			}

			// a rejected candidate may have left its decompressed image, symbols must not be read from it
			if (file_buf) {
				Buffer::deleter(file_buf);
				file_buf = nullptr;
			}
			file_buf_size = 0;

			vnode = NULLVP;
			errno_t err = vnode_lookup(path, 0, &vnode, ctxt);
			if (!err) {
				DBGLOG("mach", "readMachHeader for %s", path);
				kern_return_t readError = readMachHeader(machHeader, vnode, ctxt);
				if (readError == KERN_SUCCESS && loadUUID(machHeader) &&
					(!isKernel || isCurrentBinary())) {
					DBGLOG("mach", "found executable at path: %s", path);
					found = true;
					break;
				}

				vnode_put(vnode);
			} else {
				DBGLOG("mach", "vnode_lookup failed for %s with %d", path, err);
			}
		}
	}

	if (!found) {
		DBGLOG("mach", "couldn't find a suitable executable");
		vfs_context_rele(ctxt);
		Buffer::deleter(machHeader);
		return error;
	}

	processMachHeader(machHeader);
	if (sym_fileoff && symboltable_fileoff) {
		// read symbols from filesystem
		error = readSymbols(vnode, ctxt);
		if (error != KERN_SUCCESS)
			SYSLOG("mach", "could not read symbols");
	} else {
		SYSLOG("mach", "couldn't find the necessary mach segments or sections (linkedit %llX, sym %X)",
			   sym_fileoff, symboltable_fileoff);
	}

	vnode_put(vnode);
	vfs_context_rele(ctxt);
	// drop the iocount due to vnode_lookup()
	// we must do this or the machine gets stuck on shutdown/reboot

	Buffer::deleter(machHeader);

	return error;
}

mach_vm_address_t MachInfo::findKernelBase() {
	static mach_vm_address_t m_kernel_base {0};
	static bool m_kernel_collection {false};

	if (m_kernel_base != 0) {
		kernel_collection = m_kernel_collection;
		return m_kernel_base;
	}

	// The function choice is completely random here, yet IOLog often has a low address.
	auto tmp = reinterpret_cast<mach_vm_address_t>(IOLog);

	// Align the address
	tmp &= ~(KASLRAlignment - 1);

	// Search backwards for the kernel base address (mach-o header)
	while (true) {
		auto mh = reinterpret_cast<mach_header_native *>(tmp);
		if (mh->magic == MachMagicNative) {
#if defined (__x86_64__)
			// make sure it's the header and not some reference to the MAGIC number.
			// 0xC is MH_FILESET, available exclusively in newer SDKs.
			if (getKernelVersion() >= KernelVersion::BigSur && mh->filetype == 0xC && mh->flags == 0 && mh->reserved == 0) {
				DBGLOG("mach", "found kernel nouveau mach-o header address at %llx", tmp);
				m_kernel_collection = kernel_collection = true;
				break;
			}
#endif
			
			// Search for __TEXT segment load command.
			// 10.5 and older have __PAGEZERO first and __TEXT second.
			bool foundHeader = false;
			size_t headerSize = sizeof(mach_header_native);

			// point to the first load command
			auto addr    = reinterpret_cast<uint8_t *>(tmp) + headerSize;
			auto endaddr = reinterpret_cast<uint8_t *>(tmp) + HeaderSize;

			for (uint32_t i = 0; i < mh->ncmds; i++) {
				auto loadCmd = reinterpret_cast<load_command *>(addr);
				// a small command size makes no sense, and with 0 this could take ncmds iterations
				if (!isAligned(loadCmd) || !fitsBuffer(addr, sizeof(load_command), endaddr) ||
					loadCmd->cmdsize < sizeof(load_command) || !fitsBuffer(addr, loadCmd->cmdsize, endaddr)) {
					break;
				}

				if (loadCmd->cmd == SegmentTypeNative) {
					auto segCmd = reinterpret_cast<segment_command_native *>(loadCmd);
					if (!strncmp(segCmd->segname, "__TEXT", sizeof(segCmd->segname))) {
						foundHeader = true;
						break;
					}
				}
				addr += loadCmd->cmdsize;
			}
			
			if (foundHeader) {
				DBGLOG("mach", "found kernel mach-o header address at %llx", tmp);
				break;
			}
		}

		// 10.5 and older require 4K granularity for searching
		tmp -= getKernelVersion() >= KernelVersion::SnowLeopard ? KASLRAlignment : PAGE_SIZE;
	}

	m_kernel_base = tmp;
	return tmp;
}

bool MachInfo::setInterrupts(bool enable) {
	unsigned long flags;

	if (enable)
		asm volatile("pushf; pop %0; sti" : "=r"(flags));
	else
		asm volatile("pushf; pop %0; cli" : "=r"(flags));

	return static_cast<bool>(flags & EFL_IF) != enable;
}

kern_return_t MachInfo::setKernelWriting(bool enable, IOSimpleLock *lock) {
	static bool interruptsDisabled = false;

	kern_return_t res = KERN_SUCCESS;

	if (enable) {
		// Disable preemption
		if (lock) IOSimpleLockLock(lock);

		// Disable interrupts
		interruptsDisabled = !setInterrupts(false);
	}

	if (setWPBit(!enable) != KERN_SUCCESS) {
		SYSLOG("mach", "failed to set wp bit to %d", !enable);
		enable = false;
		res = KERN_FAILURE;
	}

	if (!enable) {
		// Enable interrupts if they were on previously
		if (!interruptsDisabled) setInterrupts(true);

		// Enable preemption
		if (lock) IOSimpleLockUnlock(lock);
	}

	return res;
}

#if defined(__x86_64__)
/**
 *  Functions to check whether a page is mapped. They are looked up, for the exports depend on the kernel version.
 */
static uint32_t (*pmapFindPhys)(void *pmap, uint64_t va);
static void **kernelPmap;

/**
 *  Check that the symbols of the boot kernel collection are still in memory.
 *
 *  The kernel frees them early at boot unless keepsyms=1 is specified, or DisableLinkeditJettison quirk is enabled in
 *  OpenCore. Reading them after that is a page fault. The symbols of the other collections stay, but may be paged out.
 *
 *  @param base     kernel collection header
 *  @param symbols  symbol table
 *  @param size     symbol table size
 *  @param strings  string table
 *
 *  @return false if the symbols cannot be accessed
 */
static bool areBootSymbolsAvailable(mach_vm_address_t base, mach_vm_address_t symbols, size_t size, mach_vm_address_t strings) {
	if (!pmapFindPhys || !kernelPmap || !base)
		return true;

	auto mh = reinterpret_cast<mach_header_64 *>(base);
	auto addr = reinterpret_cast<uint8_t *>(base) + sizeof(mach_header_64);
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		auto segCmd = reinterpret_cast<segment_command_64 *>(addr);
		if (segCmd->cmd == LC_SEGMENT_64 && !strncmp(segCmd->segname, "__LINKEDIT", sizeof(segCmd->segname))) {
			if (symbols < segCmd->vmaddr || symbols >= segCmd->vmaddr + segCmd->vmsize)
				return true;
			break;
		}
		addr += segCmd->cmdsize;
	}

	// The whole segment is freed at once
	return pmapFindPhys(*kernelPmap, symbols) && pmapFindPhys(*kernelPmap, symbols + (size > 0 ? size - 1 : 0)) &&
		pmapFindPhys(*kernelPmap, strings);
}
#endif

mach_vm_address_t MachInfo::solveSymbol(const char *symbol) {
	if (!sym_buf) {
		SYSLOG("mach", "no loaded symbols buffer found");
		return 0;
	}

	if (!symboltable_fileoff) {
		SYSLOG("mach", "no symtable offsets found");
		return 0;
	}

	if (!kaslr_slide_set) {
		SYSLOG("mach", "no slide is present");
		return 0;
	}

#if defined(__x86_64__)
	if (sym_buf_ro && !areBootSymbolsAvailable(findKernelBase(), reinterpret_cast<mach_vm_address_t>(sym_buf) + symboltable_fileoff - sym_fileoff,
		symboltable_nr_symbols * sizeof(nlist_64), reinterpret_cast<mach_vm_address_t>(sym_buf) + stringtable_fileoff - sym_fileoff)) {
		SYSLOG("mach", "cannot find %s, the kernel freed the symbols. Enable DisableLinkeditJettison in OpenCore or use keepsyms=1", symbol);
		return 0;
	}
#endif

	// the lookup itself (Rust, kern_mach_core.h) works on the buffer and returns the value without the slide
	uint64_t value = 0;
	if (lilu_mach_solve_symbol(sym_buf, sym_size, sym_fileoff, symboltable_fileoff, symboltable_nr_symbols, stringtable_fileoff, Image64, symbol, &value)) {
		DBGLOG("mach", "found symbol %s at 0x%llx (non-aslr 0x%llx)", symbol, value + kaslr_slide, value);
		// the symbol values are without kernel ASLR so we need to add it
		return value + kaslr_slide;
	}

	return 0;
}

kern_return_t MachInfo::readMachHeader(uint8_t *buffer, vnode_t vnode, vfs_context_t ctxt, off_t off) {
	int error = FileIO::readFileData(buffer, off, HeaderSize, vnode, ctxt);
	if (error) {
		SYSLOG("mach", "mach header read failed with %d error", error);
		return KERN_FAILURE;
	}

#ifdef LILU_COMPRESSION_SUPPORT
	static constexpr uint32_t CompressionMagic {Compression::Magic};
#else
	static constexpr uint32_t CompressionMagic {0};
#endif /* LILU_COMPRESSION_SUPPORT */

	while (1) {
		DBGLOG("mach", "readMachHeader got magic %08X", *reinterpret_cast<uint32_t *>(buffer));

		uint32_t sliceOffset = 0;
		switch (lilu_mach_classify_header(buffer, HeaderSize, off, MachMagicNative, MachCpuTypeNative, CompressionMagic, &sliceOffset)) {
			case LILU_MACH_HEADER_NATIVE:
				fat_offset = off;
				return KERN_SUCCESS;
			case LILU_MACH_HEADER_FAT:
				// offset 0 is the fat header itself and would recurse forever
				if (sliceOffset == 0) {
					SYSLOG("mach", "invalid fat slice offset");
					return KERN_FAILURE;
				}
				return readMachHeader(buffer, vnode, ctxt, sliceOffset);
#ifdef LILU_COMPRESSION_SUPPORT
			case LILU_MACH_HEADER_COMPRESSED: {
				if (file_buf) {
					SYSLOG("mach", "compressed image found inside of a compressed image");
				} else if (allow_decompress) {
					auto header = reinterpret_cast<Compression::Header *>(buffer);
					auto compressedBuf = Buffer::create<uint8_t>(OSSwapInt32(header->compressed));
					if (!compressedBuf) {
						SYSLOG("mach", "failed to allocate memory for reading mach binary");
					} else if (FileIO::readFileData(compressedBuf, off+sizeof(Compression::Header), OSSwapInt32(header->compressed),
													vnode, ctxt) != KERN_SUCCESS) {
						SYSLOG("mach", "failed to read compressed binary");
						Buffer::deleter(compressedBuf);
					} else {
						uint32_t comp = OSSwapInt32(header->compressed);
						uint32_t dec  = OSSwapInt32(header->decompressed);
						DBGLOG("mach", "decompressing %u bytes (estimated %u bytes) with %X compression mode", comp, dec, header->compression);

						if (dec >= HeaderSize) {
							file_buf = Compression::decompress(header->compression, dec, compressedBuf, comp);
							// Try again
							if (file_buf) {
								file_buf_size = dec;
								lilu_os_memcpy(buffer, file_buf, HeaderSize);
								Buffer::deleter(compressedBuf);
								continue;
							}
						} else {
							SYSLOG("mach", "decompression disallowed due to low out size %u", dec);
						}
						Buffer::deleter(compressedBuf);
					}
				} else {
					SYSLOG("mach", "decompression disallowed due to lowmem flag");
				}
				return KERN_FAILURE;
			}
#endif /* LILU_COMPRESSION_SUPPORT */
			default:
				SYSLOG("mach", "read mach has unsupported %X magic or no %s slice", *reinterpret_cast<uint32_t *>(buffer), Configuration::currentArch);
				return KERN_FAILURE;
		}
	}

	return KERN_FAILURE;
}

kern_return_t MachInfo::readSymbols(vnode_t vnode, vfs_context_t ctxt) {
	// we know the location of linkedit and offsets into symbols and their strings
	// now we need to read linkedit into a buffer so we can process it later
	// __LINKEDIT total size is around 1MB
	// we should free this buffer later when we don't need anymore to solve symbols
	//
	// on 32-bit MH_OBJECT, symbols are not contained within a segment
	sym_buf = Buffer::create<uint8_t>(sym_size);
	if (!sym_buf) {
		SYSLOG("mach", "Could not allocate enough memory (%zu) for symbols", sym_size);
		return KERN_FAILURE;
	}

#ifdef LILU_COMPRESSION_SUPPORT
	if (file_buf) {
		if (file_buf_size >= sym_size && file_buf_size - sym_size >= sym_fileoff) {
			lilu_os_memcpy(sym_buf, file_buf + sym_fileoff, sym_size);
			return KERN_SUCCESS;
		}
		SYSLOG("mach", "requested linkedit (%llu %zu) exceeds file buf size (%u)", sym_fileoff, sym_size, file_buf_size);
	} else
#endif /* LILU_COMPRESSION_SUPPORT */
	{
		int error = FileIO::readFileData(sym_buf, fat_offset + sym_fileoff, sym_size, vnode, ctxt);
		if (!error)
			return KERN_SUCCESS;
		SYSLOG("mach", "symbols read failed with %d error", error);
	}

	Buffer::deleter(sym_buf);
	sym_buf = nullptr;

	return KERN_FAILURE;
}

void MachInfo::findSectionBounds(void *ptr, size_t sourceSize, vm_address_t &vmsegment, vm_address_t &vmsection, void *&sectionptr, size_t &sectionSize, const char *segmentName, const char *sectionName, cpu_type_t cpu) {
	lilu_mach_section sect;
	lilu_mach_find_section_bounds(static_cast<uint8_t *>(ptr), sourceSize, segmentName, sectionName, cpu, &sect);

	vmsegment = vmsection = 0;
	sectionptr = nullptr;
	sectionSize = 0;
	if (sect.found) {
		vmsegment = static_cast<vm_address_t>(sect.vmsegment);
		vmsection = static_cast<vm_address_t>(sect.vmsection);
		sectionptr = static_cast<uint8_t *>(ptr) + sect.section_offset;
		sectionSize = static_cast<size_t>(sect.section_size);
		DBGLOG("mach", "found section %s size %llu in segment %s", sectionName, sect.section_size, segmentName);
	}
}

void MachInfo::freeFileBufferResources() {
	if (file_buf) {
		Buffer::deleter(file_buf);
		file_buf = nullptr;
	}

	if (prelink_dict) {
		prelink_dict->release();
		prelink_dict = nullptr;
	}
}

void MachInfo::processMachHeader(void *header) {
	lilu_mach_header_info info = {};
	if (!lilu_mach_process_header(static_cast<uint8_t *>(header), HeaderSize, Image64, &info))
		SYSLOG("mach", "invalid load command in the header of info %s", safeString(objectId));

	// what was found before a malformed command stays valid
	if (info.have_text) {
		DBGLOG("mach", "header processing found TEXT");
		disk_text_addr = info.disk_text_addr;
	}
	if (info.have_linkedit) {
		DBGLOG("mach", "header processing found LINKEDIT");
		sym_fileoff = info.sym_fileoff;
		sym_size = static_cast<size_t>(info.sym_size);
	}
	if (info.have_symtab) {
		DBGLOG("mach", "header processing found SYMTAB");
		symboltable_fileoff = info.symboltable_fileoff;
		symboltable_nr_symbols = info.symboltable_nr_symbols;
		stringtable_fileoff = info.stringtable_fileoff;
		stringtable_size = info.stringtable_size;
	}
}

void MachInfo::updatePrelinkInfo() {
	if (!prelink_dict && isKernel && file_buf) {
		vm_address_t tmpSeg, tmpSect;
		void *tmpSectPtr;
		size_t tmpSectSize;
		findSectionBounds(file_buf, file_buf_size, tmpSeg, tmpSect, tmpSectPtr, tmpSectSize, "__PRELINK_INFO", "__info");
		size_t startoff = tmpSectSize && static_cast<uint8_t *>(tmpSectPtr) >= file_buf ?
		                static_cast<uint8_t *>(tmpSectPtr) - file_buf : file_buf_size;
		if (tmpSectSize > 0 && file_buf_size > startoff && file_buf_size - startoff >= tmpSectSize) {
			auto xmlData = static_cast<const char *>(tmpSectPtr);
			auto objData = xmlData[tmpSectSize-1] == '\0' ? OSUnserializeXML(xmlData, nullptr) : nullptr;
			prelink_dict = OSDynamicCast(OSDictionary, objData);
			if (prelink_dict) {
				findSectionBounds(file_buf, file_buf_size, tmpSeg, tmpSect, tmpSectPtr, tmpSectSize, "__PRELINK_TEXT", "__text");
				if (tmpSectSize){
					prelink_addr = static_cast<uint8_t *>(tmpSectPtr);
					prelink_vmaddr = tmpSect;
					// If _PrelinkLinkKASLROffsets is set, then addresses are already slid
					prelink_slid = prelink_dict->getObject("_PrelinkLinkKASLROffsets");
				} else {
					SYSLOG("mach", "unable to get prelink offset");
					prelink_dict->release();
					prelink_dict = nullptr;
				}
			} else if (objData) {
				SYSLOG("mach", "unable to parse prelink info section");
				objData->release();
			} else {
				SYSLOG("mach", "unable to deserialize prelink info section");
			}
		} else {
			SYSLOG("mach", "unable to find prelink info section");
		}
	}
}

uint8_t *MachInfo::findImage(const char *identifier, uint32_t &imageSize, mach_vm_address_t &slide, bool &missing) {
	updatePrelinkInfo();

	if (prelink_dict) {
		// The array belongs to prelink_dict and is gone with it, so it cannot be cached
		auto imageArr = OSDynamicCast(OSArray, prelink_dict->getObject("_PrelinkInfoDictionary"));
		if (imageArr) {
			uint32_t imageNum = imageArr->getCount();

			for (uint32_t i = 0; i < imageNum; i++) {
				auto image = OSDynamicCast(OSDictionary, imageArr->getObject(i));
				if (image) {
					auto imageID = OSDynamicCast(OSString, image->getObject("CFBundleIdentifier"));
					if (imageID && imageID->isEqualTo(identifier)) {
						DBGLOG("mach", "found kext %s at %u of prelink", identifier, i);
						auto saddr = OSDynamicCast(OSNumber, image->getObject("_PrelinkExecutableSourceAddr"));
						auto laddr = OSDynamicCast(OSNumber, image->getObject("_PrelinkExecutableLoadAddr"));
						auto size = OSDynamicCast(OSNumber, image->getObject("_PrelinkExecutableSize"));

						if (saddr && laddr && size) {
							imageSize = size->unsigned32BitValue();
							uint8_t *imageaddr = (saddr->unsigned64BitValue() - prelink_vmaddr) + prelink_addr;
							auto startoff = imageaddr >= file_buf ? imageaddr - file_buf : file_buf_size;
							if (file_buf_size > startoff && file_buf_size - startoff >= imageSize) {
								// Normally all the kexts are off by kaslr slide unless already slid
								slide = !prelink_slid ? kaslr_slide : 0;
								return imageaddr;
							} else {
								SYSLOG("mach", "invalid addresses of kext %s at %u of %u prelink", identifier, i, imageNum);
							}
						} else {
							SYSLOG("mach", "unable to obtain addr and size for %s at %u of %u prelink", identifier, i, imageNum);
						}

						return nullptr;
					}
				} else {
					SYSLOG("mach", "prelink %u of %u is not a dictionary", i, imageNum);
				}
			}

			// We optimise our boot process by ignoring unused kexts
			missing = true;
		} else {
			SYSLOG("mach", "unable to find prelink info array");
		}
	}

	return nullptr;
}

kern_return_t MachInfo::getAddressSlots(mach_header_64 *hdr, segment_command_64 *segment) {
	if (segment->nsects == 0) {
		return KERN_FAILURE;
	}

	auto first = reinterpret_cast<section_64 *>(segment + 1);
	auto last = first + (segment->nsects - 1);

	uint64_t slots = 0, slotsEnd = 0;
	if (!lilu_mach_address_slots(reinterpret_cast<uint64_t>(hdr), hdr->sizeofcmds, first->addr, last->addr, last->size,
								 segment->vmaddr, segment->vmsize, &slots, &slotsEnd)) {
		SYSLOG("mach", "Invalid section address for address slots");
		return KERN_FAILURE;
	}

	// The slots are changed when several plugins route the same function, a write of an aligned value is atomic
	address_slots = alignValue(static_cast<mach_vm_address_t>(slots), static_cast<mach_vm_address_t>(sizeof(mach_vm_address_t)));
	address_slots_end = static_cast<mach_vm_address_t>(slotsEnd);

	DBGLOG("mach", "activating slots for %s in " PRIKADDR " - " PRIKADDR, objectId, CASTKADDR(address_slots), CASTKADDR(address_slots_end));

	return KERN_SUCCESS;
}

kern_return_t MachInfo::kcGetRunningAddresses(mach_vm_address_t slide) {
#if defined (__i386__)
	// KC is not supported on 32-bit.
	return KERN_FAILURE;
	
#elif defined (__x86_64__)
	// We are meant to know the base address of kexts
	mach_vm_address_t base = slide ? slide : findKernelBase();

	if (base == 0) {
		SYSLOG("mach", "unknown base for kc mode, aborting");
		return KERN_FAILURE;
	}

	auto mh = reinterpret_cast<mach_header_64 *>(base);
	mach_header_64 *inner = nullptr;

	// __LINKEDIT is present in the inner kernel only.
	if (isKernel) {
		auto addr = reinterpret_cast<uint8_t *>(mh) + sizeof(mach_header_64);
		DBGLOG("mach", "looking up inner kernel in %u commands at " PRIKADDR, mh->ncmds, CASTKADDR(mh));
		for (uint32_t i = 0; i < mh->ncmds; i++) {
			auto loadCmd = reinterpret_cast<load_command *>(addr);

			if (loadCmd->cmd == LC_SEGMENT_64) {
				segment_command_64 *segCmd = reinterpret_cast<segment_command_64 *>(loadCmd);
				if (!strncmp(segCmd->segname, "__TEXT_EXEC", sizeof(segCmd->segname))) {
					inner = reinterpret_cast<mach_header_64 *>(segCmd->vmaddr);
					break;
				}
			}
			addr += loadCmd->cmdsize;
		}

		if (!inner) {
			SYSLOG("mach", "failed to find inner kernel kc mach-o");
			return KERN_FAILURE;
		}
	} else {
		inner = mh;
	}

	DBGLOG("mach", "got nouveau mach-o for %s at " PRIKADDR, objectId, CASTKADDR(inner));

	mach_vm_address_t last_addr = 0;

	auto addr = reinterpret_cast<uint8_t *>(inner) + sizeof(mach_header_64);
	for (uint32_t i = 0; i < inner->ncmds; i++) {
		load_command *loadCmd = reinterpret_cast<load_command *>(addr);

		if (loadCmd->cmd == LC_SEGMENT_64) {
			auto segCmd = reinterpret_cast<segment_command_64 *>(loadCmd);
			DBGLOG("mach", "%s has segment is %s from " PRIKADDR " to " PRIKADDR, objectId, segCmd->segname,
				   CASTKADDR(segCmd->vmaddr), CASTKADDR(segCmd->vmaddr + segCmd->vmsize));

			// Try to find space for address slots in __TEXT segment
			if (!strncmp(segCmd->segname, "__TEXT", sizeof(segCmd->segname)) && (slide || isKernel)) {
				(void) getAddressSlots(inner, segCmd);
			}
			
			if (!sym_buf && !strncmp(segCmd->segname, "__LINKEDIT", sizeof(segCmd->segname))) {
				sym_buf = reinterpret_cast<uint8_t *>(segCmd->vmaddr);
				sym_fileoff = segCmd->fileoff;
				sym_size = (size_t)segCmd->vmsize;
				sym_buf_ro = true;
			} else if (segCmd->vmaddr + segCmd->vmsize > last_addr) {
				// We exclude __LINKEDIT here as it is much farther from the rest of the segments,
				// and we will unlikely need to patch it anyway. Doing this makes it much safer
				// to apply patches, as they will not hit unmapped areas.
				last_addr = segCmd->vmaddr + segCmd->vmsize;
			}
		} else if (!symboltable_fileoff && loadCmd->cmd == LC_SYMTAB) {
			auto symtab_cmd = reinterpret_cast<symtab_command *>(loadCmd);
			symboltable_fileoff = symtab_cmd->symoff;
			symboltable_nr_symbols = symtab_cmd->nsyms;
			stringtable_fileoff = symtab_cmd->stroff;
		}

		addr += loadCmd->cmdsize;
	}

	if (!sym_buf || !symboltable_fileoff) {
		SYSLOG("mach", "failed to find kc linkedit %d symtab %d", sym_buf != nullptr, symboltable_fileoff != 0);
		return KERN_FAILURE;
	}

	if (last_addr < reinterpret_cast<mach_vm_address_t>(inner)) {
		SYSLOG("mach", "invalid last address " PRIKADDR " with header " PRIKADDR, CASTKADDR(last_addr), CASTKADDR(inner));
		return KERN_FAILURE;
	}

	kaslr_slide_set = true;
	prelink_slid = true;
	running_mh = inner;
	memory_size = (size_t)(last_addr - reinterpret_cast<mach_vm_address_t>(inner));

	if (isKernel && !pmapFindPhys) {
		kernelPmap = reinterpret_cast<void **>(solveSymbol("_kernel_pmap"));
		pmapFindPhys = reinterpret_cast<decltype(pmapFindPhys)>(solveSymbol("_pmap_find_phys"));
	}

	return KERN_SUCCESS;

#else
#error Unsupported arch.
#endif
}

mach_vm_address_t MachInfo::getAddressSlot() {
	while (address_slots && address_slots + sizeof(mach_vm_address_t) <= address_slots_end) {
		auto slot = address_slots;
		address_slots += sizeof(mach_vm_address_t);
		// The free space is zeroed. A reloaded kext from a kernel collection may still use its previous slots.
		if (*reinterpret_cast<mach_vm_address_t *>(slot) == 0)
			return slot;
	}
	return 0;
}

kern_return_t MachInfo::getRunningAddresses(mach_vm_address_t slide, size_t size, bool force) {
	if (force) {
		kaslr_slide_set = false;
		running_mh = nullptr;
		running_text_addr = 0;
		memory_size = 0;
		// the free space in the previous load may belong to something else now
		address_slots = address_slots_end = 0;
		// symbols of a kext in a kernel collection point into the previous load, look them up again
		if (sym_buf_ro) {
			sym_buf = nullptr;
			sym_buf_ro = false;
			symboltable_fileoff = 0;
		}
	}

	if (kaslr_slide_set) return KERN_SUCCESS;

	if (size > 0) memory_size = size;

	// We are meant to know the base address of kexts
	mach_vm_address_t base = slide ? slide : findKernelBase();

	if (kernel_collection && !sym_buf)
		return kcGetRunningAddresses(slide);

	if (base != 0) {
		// get the vm address of __TEXT segment
		auto mh = reinterpret_cast<mach_header_native *>(base);
		auto headerSize = sizeof(mach_header_native);

		load_command *loadCmd;
		auto addr = reinterpret_cast<uint8_t *>(base) + headerSize;
		auto endaddr = reinterpret_cast<uint8_t *>(base) + HeaderSize;
		for (uint32_t i = 0; i < mh->ncmds; i++) {
			loadCmd = reinterpret_cast<load_command *>(addr);

			if (!isAligned(loadCmd)) {
				SYSLOG("mach", "running command %u invalid position in %s", i, safeString(objectId));
				return KERN_FAILURE;
			}

			if (!fitsBuffer(addr, sizeof(load_command), endaddr) || !fitsBuffer(addr, loadCmd->cmdsize, endaddr)) {
				SYSLOG("mach", "running command %u of info %s exceeds header size", i, safeString(objectId));
				return KERN_FAILURE;
			}

			if (loadCmd->cmd == SegmentTypeNative) {
				auto segCmd = reinterpret_cast<segment_command_native *>(loadCmd);
				if (!strncmp(segCmd->segname, "__TEXT", sizeof(segCmd->segname))) {
					running_text_addr = segCmd->vmaddr;
					running_mh = mh;

#if defined(__x86_64__)
					(void) getAddressSlots(mh, segCmd);
#endif
					break;
				}
#if defined(__i386__)
				// MH_OBJECT has a single unnamed segment
				else if (mh->filetype == MH_OBJECT && !strncmp(segCmd->segname, "", sizeof(segCmd->segname))) {
					for (uint32_t j = 0; j < segCmd->nsects; j++) {
						auto sect = reinterpret_cast<section *>(segCmd + 1) + j;
						
						if (!strncmp(sect->sectname, "__text", sizeof(sect->sectname))) {
							running_text_addr = sect->addr;
							running_mh = mh;
							
							// MH_OBJECT may have a file offset, align to the next page and add to the slide.
							slide += alignValue(sect->offset);
							break;
						}
					}
				}
				
				if (running_text_addr)
					break;
#endif
			}
			addr += loadCmd->cmdsize;
		}
	}

	// compute kaslr slide
	if (
#if defined(__x86_64__)
			running_text_addr &&
#endif
			running_mh) {
		if (!slide) // This is kernel image
			kaslr_slide = running_text_addr - disk_text_addr;
		else // This is kext image
			kaslr_slide = prelink_slid ? prelink_vmaddr : slide;
		kaslr_slide_set = true;

		DBGLOG("mach", "aslr/load slide is 0x%llx", kaslr_slide);
	} else {
		SYSLOG("mach", "couldn't find the running addresses");
		return KERN_FAILURE;
	}

	return KERN_SUCCESS;
}

kern_return_t MachInfo::setRunningAddresses(mach_vm_address_t slide, size_t size) {
	memory_size = size;
	kaslr_slide = slide;
	kaslr_slide_set = true;
	return KERN_SUCCESS;
}

void MachInfo::getRunningPosition(uint8_t * &header, size_t &size) {
	header = reinterpret_cast<uint8_t *>(running_mh);
	size = memory_size > 0 ? memory_size : HeaderSize;
	DBGLOG("mach", "getRunningPosition %p of memory %lu size", header, size);
}

uint64_t *MachInfo::getUUID(void *header) {
	if (!header) return nullptr;

	return reinterpret_cast<uint64_t *>(const_cast<uint8_t *>(lilu_mach_find_uuid(static_cast<uint8_t *>(header), HeaderSize, Image64)));
}

bool MachInfo::loadUUID(void *header) {
	// Versions older than 10.5 may not have UUIDs on system binaries.
	if (getKernelVersion() < KernelVersion::Leopard)
		return true;
	
	auto p = getUUID(header);
	if (p) {
		self_uuid[0] = p[0];
		self_uuid[1] = p[1];
		return true;
	}
	return false;
}

bool MachInfo::isCurrentBinary(mach_vm_address_t base) {
	if (kernel_collection)
		return true;
	
	// Versions older than 10.5 may not have UUIDs on system binaries.
	if (getKernelVersion() < KernelVersion::Leopard)
		return true;

	auto binaryBase = reinterpret_cast<void *>(base ? base : findKernelBase());
	auto binaryUUID = binaryBase ? getUUID(binaryBase) : nullptr;

	bool match = binaryUUID && self_uuid[0] == binaryUUID[0] && self_uuid[1] == binaryUUID[1];

	if (!match) {
		if (binaryUUID)
			DBGLOG("mach", "binary UUID is " PRIUUID, CASTUUID(binaryUUID));
		else
			DBGLOG("mach", "binary UUID is missing");
		DBGLOG("mach", "self UUID is " PRIUUID, CASTUUID(self_uuid));
	}

	return match;
}

kern_return_t MachInfo::setWPBit(bool enable) {
	static bool writeProtectionDisabled = false;

	uintptr_t cr0 = get_cr0();

	if (enable && !writeProtectionDisabled) {
		// Set the WP bit
		cr0 = cr0 | CR0_WP;
		set_cr0(cr0);
		return (get_cr0() & CR0_WP) != 0 ? KERN_SUCCESS : KERN_FAILURE;
	}

	if (!enable) {
		// Remove the WP bit
		writeProtectionDisabled = (cr0 & CR0_WP) == 0;
		if (!writeProtectionDisabled) {
			cr0 = cr0 & ~CR0_WP;
			set_cr0(cr0);
		}
	}

	return (get_cr0() & CR0_WP) == 0 ? KERN_SUCCESS : KERN_FAILURE;
}
