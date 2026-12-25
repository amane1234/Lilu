// The reading parts of MachInfo (kern_mach.cpp) as they were before they moved to Rust (commit a27b3e4),
// transcribed with the kernel services removed: logging, FileIO, MachInfo's members that are not read are gone,
// and what the functions stored in members is stored in struct Ref. The differential test (MachDiff.cpp)
// requires the Rust port (kern_mach_core.h) to give the same results.
//
// The code is the original on purpose, including what it does wrong: it reads past the end of the buffer in a
// few malformed cases, and treats the bytes of a header with an unknown magic as load commands. MachDiff.cpp tells
// these cases from real differences. Two things are changed, since the tests cannot run with them:
//   - a load command of size 0 ends the walk. The original read it again ncmds times, up to 4 billion, for the
//     same result.
//   - the end of a section is compared as a size. The original added the size to a pointer, which overflows.

#ifndef MACH_REFERENCE_HPP
#define MACH_REFERENCE_HPP

#include <string.h>

#include "MachCompat.h"

namespace ref {

// what kern_mach.hpp called native: the 64-bit structures on x86_64, the 32-bit ones on i386
struct Native64 {
    typedef struct mach_header_64 mach_header_native;
    typedef struct segment_command_64 segment_command_native;
    typedef struct nlist_64 nlist_native;
    static const uint32_t SegmentTypeNative = LC_SEGMENT_64;
    static const bool is64 = true;
};
struct Native32 {
    typedef struct mach_header mach_header_native;
    typedef struct segment_command segment_command_native;
    typedef struct nlist nlist_native;
    static const uint32_t SegmentTypeNative = LC_SEGMENT;
    static const bool is64 = false;
};

typedef uint64_t vm_address_t;
typedef uint64_t mach_vm_address_t;
typedef int32_t cpu_type_t;

static const size_t HeaderSize = 0x2000;

template<typename T>
inline bool isAligned(T *p) {
    return reinterpret_cast<uintptr_t>(p) % alignof(T) == 0;
}

static inline uint32_t OSSwapInt32(uint32_t v) { return __builtin_bswap32(v); }

// ---- MachInfo::readMachHeader(): what it decides about the buffer it read at file offset off ----

enum Kind { Invalid, Native, Fat, Compressed };

struct Classified {
    Kind kind;
    uint32_t offset;
};

static Classified classify(uint8_t *buffer, off_t off, uint32_t MachMagicNative, cpu_type_t MachCpuTypeNative, uint32_t compressionMagic) {
    auto magicPtr = reinterpret_cast<uint32_t *>(buffer);
    if (!isAligned(magicPtr))
        return {Invalid, 0};

    switch (*magicPtr) {
        case 0: break;
    }
    if (*magicPtr == MachMagicNative)
        return {Native, 0};
    if (*magicPtr == FAT_CIGAM || *magicPtr == FAT_MAGIC) {
        if (off != 0)
            return {Invalid, 0};

        bool swapBytes = *magicPtr == FAT_CIGAM;
        uint32_t num = reinterpret_cast<fat_header *>(buffer)->nfat_arch;
        if (swapBytes) num = OSSwapInt32(num);
        if (static_cast<size_t>(num) * sizeof(fat_arch) > HeaderSize - sizeof(fat_arch))
            return {Invalid, 0};

        for (uint32_t i = 0; i < num; i++) {
            auto arch = reinterpret_cast<fat_arch *>(buffer + i * sizeof(fat_arch) + sizeof(fat_header));
            cpu_type_t cpu = arch->cputype;
            if (swapBytes) cpu = OSSwapInt32(cpu);
            if (cpu == MachCpuTypeNative) {
                uint32_t offset = arch->offset;
                if (swapBytes) offset = OSSwapInt32(offset);
                return {Fat, offset};
            }
        }
        return {Invalid, 0};
    }
    if (compressionMagic != 0 && *magicPtr == compressionMagic)
        return {Compressed, 0};
    return {Invalid, 0};
}

// ---- MachInfo::processMachHeader() ----

template <typename N>
struct Ref {
    mach_vm_address_t disk_text_addr = 0;
    uint64_t sym_fileoff = 0;
    size_t sym_size = 0;
    uint32_t symboltable_fileoff = 0;
    uint32_t symboltable_nr_symbols = 0;
    uint32_t stringtable_fileoff = 0;
    uint32_t stringtable_size = 0;
    uint8_t *sym_buf = nullptr;
    bool kaslr_slide_set = true;
    mach_vm_address_t kaslr_slide = 0;

    void processMachHeader(void *header) {
        auto mh = static_cast<typename N::mach_header_native *>(header);
        size_t headerSize = sizeof(typename N::mach_header_native);

        // point to the first load command
        auto addr    = static_cast<uint8_t *>(header) + headerSize;
        auto endaddr = static_cast<uint8_t *>(header) + HeaderSize;
        // iterate over all load cmds and retrieve required info to solve symbols
        // __LINKEDIT location and symbol/string table location
        for (uint32_t i = 0; i < mh->ncmds; i++) {
            auto loadCmd = reinterpret_cast<load_command *>(addr);

            if (!isAligned(loadCmd)) {
                return;
            }

            if (addr + sizeof(load_command) > endaddr || addr + loadCmd->cmdsize > endaddr) {
                return;
            }

            if (loadCmd->cmd == N::SegmentTypeNative) {
                auto segCmd = reinterpret_cast<typename N::segment_command_native *>(loadCmd);
                // use this one to retrieve the original vm address of __TEXT so we can compute kernel aslr slide
                if (!strncmp(segCmd->segname, "__TEXT", sizeof(segCmd->segname))) {
                    disk_text_addr = segCmd->vmaddr;
                } else if (!strncmp(segCmd->segname, "__LINKEDIT", sizeof(segCmd->segname))) {
                    sym_fileoff = segCmd->fileoff;
                    sym_size = (size_t)segCmd->filesize;
                }
            }
            // table information available at LC_SYMTAB command
            else if (loadCmd->cmd == LC_SYMTAB) {
                auto symtab_cmd = reinterpret_cast<symtab_command *>(loadCmd);
                symboltable_fileoff = symtab_cmd->symoff;
                symboltable_nr_symbols = symtab_cmd->nsyms;
                stringtable_fileoff = symtab_cmd->stroff;
                stringtable_size = symtab_cmd->strsize;
            }
            if (loadCmd->cmdsize == 0) break;
            addr += loadCmd->cmdsize;
        }

        // 32-bit MH_OBJECT does not have a __LINKEDIT segment for symbols
        if (!N::is64 && mh->filetype == MH_OBJECT && symboltable_fileoff && !sym_fileoff) {
            if (symboltable_fileoff < stringtable_fileoff) {
                sym_fileoff = symboltable_fileoff;
                sym_size = (stringtable_fileoff - symboltable_fileoff) + stringtable_size;
            } else {
                sym_fileoff = stringtable_fileoff;
                sym_size = (symboltable_fileoff - stringtable_fileoff) + (symboltable_nr_symbols * sizeof(typename N::nlist_native));
            }
        }
    }

    mach_vm_address_t solveSymbol(const char *symbol) {
        if (!sym_buf) {
            return 0;
        }

        if (!symboltable_fileoff) {
            return 0;
        }

        if (!kaslr_slide_set) {
            return 0;
        }

        auto nlist = reinterpret_cast<typename N::nlist_native *>(sym_buf + (symboltable_fileoff - sym_fileoff));
        auto strlist = reinterpret_cast<char *>(sym_buf + (stringtable_fileoff - sym_fileoff));
        auto endaddr = sym_buf + sym_size;

        if (reinterpret_cast<uint8_t *>(nlist) >= sym_buf && reinterpret_cast<uint8_t *>(strlist) >= sym_buf) {
            auto symlen = strlen(symbol) + 1;
            for (uint32_t i = 0; i < symboltable_nr_symbols; i++, nlist++) {
                if (reinterpret_cast<uint8_t *>(nlist+1) <= endaddr) {
                    // get the pointer to the symbol entry and extract its symbol string
                    auto symbolStr = reinterpret_cast<char *>(strlist + nlist->n_un.n_strx);
                    // find if symbol matches
                    if (reinterpret_cast<uint8_t *>(symbolStr + symlen) <= endaddr && (nlist->n_type & N_STAB) == 0 && !strncmp(symbol, symbolStr, symlen)) {
                        // the symbol values are without kernel ASLR so we need to add it
                        return nlist->n_value + kaslr_slide;
                    }
                } else {
                    break;
                }
            }
        }

        return 0;
    }
};

// ---- MachInfo::getUUID() ----

template <typename N>
static uint64_t *getUUID(void *header) {
    if (!header) return nullptr;

    auto mh = static_cast<typename N::mach_header_native *>(header);
    size_t size = sizeof(typename N::mach_header_native);

    auto *addr = static_cast<uint8_t *>(header) + size;
    auto endaddr = static_cast<uint8_t *>(header) + HeaderSize;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        auto loadCmd = reinterpret_cast<load_command *>(addr);

        if (!isAligned(loadCmd)) {
            return nullptr;
        }

        if (addr + sizeof(load_command) > endaddr || addr + loadCmd->cmdsize > endaddr) {
            return nullptr;
        }

        if (loadCmd->cmd == LC_UUID)
            return reinterpret_cast<uint64_t *>(reinterpret_cast<uuid_command *>(loadCmd)->uuid);

        if (loadCmd->cmdsize == 0) break;
        addr += loadCmd->cmdsize;
    }

    return nullptr;
}

// ---- MachInfo::findSectionBounds() ----

static void findSectionBounds(void *ptr, size_t sourceSize, vm_address_t &vmsegment, vm_address_t &vmsection, void *&sectionptr, size_t &sectionSize, const char *segmentName, const char *sectionName, cpu_type_t cpu) {
    vmsegment = vmsection = 0;
    sectionptr = 0;
    sectionSize = 0;

    auto header = static_cast<mach_header *>(ptr);
    auto cmd = static_cast<load_command *>(ptr);

    if (!isAligned(header) || sourceSize < HeaderSize) {
        return;
    }

    if (header->magic == MH_MAGIC_64) {
        reinterpret_cast<uintptr_t &>(cmd) += sizeof(mach_header_64);
    } else if (header->magic == MH_MAGIC) {
        reinterpret_cast<uintptr_t &>(cmd) += sizeof(mach_header);
    } else if (header->magic == FAT_CIGAM || header->magic == FAT_MAGIC) {
        if (cpu == 0) {
            return;
        }

        fat_header *fheader = static_cast<fat_header *>(ptr);
        bool swapBytes = header->magic == FAT_CIGAM;
        uint32_t num = fheader->nfat_arch;
        if (swapBytes) num = OSSwapInt32(num);

        if (static_cast<uint64_t>(num) * sizeof(fat_arch) > HeaderSize - sizeof(fat_arch)) {
            return;
        }

        fat_arch *farch = reinterpret_cast<fat_arch *>(reinterpret_cast<uintptr_t>(ptr) + sizeof(fat_header));
        for (size_t i = 0; i < num; i++, farch++) {
            cpu_type_t rcpu = farch->cputype;
            if (swapBytes) rcpu = OSSwapInt32(rcpu);
            if (rcpu == cpu) {
                uint32_t off = farch->offset;
                uint32_t sz  = farch->size;
                if (swapBytes) {
                    off = OSSwapInt32(off);
                    sz = OSSwapInt32(sz);
                }

                if (static_cast<uint64_t>(off) + sz > sourceSize) {
                    return;
                }

                findSectionBounds(static_cast<uint8_t *>(ptr) + off, sourceSize - off, vmsegment, vmsection, sectionptr, sectionSize, segmentName, sectionName, 0);
                break;
            }
        }
        return;
    }

    uint8_t *endaddr = static_cast<uint8_t *>(ptr) + sourceSize;

    for (uint32_t no = 0; no < header->ncmds; no++) {
        if (!isAligned(cmd)) {
            return;
        }

        if (reinterpret_cast<uint8_t *>(cmd) + sizeof(load_command) > endaddr || reinterpret_cast<uint8_t *>(cmd) + cmd->cmdsize > endaddr) {
            return;
        }

        if (cmd->cmd == LC_SEGMENT) {
            auto scmd = reinterpret_cast<segment_command *>(cmd);
            if (!strncmp(scmd->segname, segmentName, sizeof(scmd->segname))) {
                auto sect = reinterpret_cast<section *>(cmd);
                reinterpret_cast<uintptr_t &>(sect) += sizeof(*scmd);

                if (reinterpret_cast<uint8_t *>(sect) + sizeof(*sect) * static_cast<uint64_t>(scmd->nsects) > endaddr) {
                    return;
                }

                for (uint32_t sno = 0; sno < scmd->nsects; sno++) {
                    if (!strncmp(sect->sectname, sectionName, sizeof(sect->sectname))) {
                        auto sptr = static_cast<uint8_t *>(ptr) + sect->offset;
                        if (sect->offset > sourceSize || sect->size > sourceSize - sect->offset) {
                            return;
                        }
                        vmsegment = scmd->vmaddr;
                        vmsection = sect->addr;
                        sectionptr = sptr;
                        sectionSize = static_cast<size_t>(sect->size);
                        return;
                    }

                    sect++;
                }
            }
        } else if (cmd->cmd == LC_SEGMENT_64) {
            auto scmd = reinterpret_cast<segment_command_64 *>(cmd);
            if (!strncmp(scmd->segname, segmentName, sizeof(scmd->segname))) {
                auto sect = reinterpret_cast<section_64 *>(cmd);
                reinterpret_cast<uintptr_t &>(sect) += sizeof(*scmd);

                if (reinterpret_cast<uint8_t *>(sect) + sizeof(*sect) * static_cast<uint64_t>(scmd->nsects) > endaddr) {
                    return;
                }

                for (uint32_t sno = 0; sno < scmd->nsects; sno++) {
                    if (!strncmp(sect->sectname, sectionName, sizeof(sect->sectname))) {
                        auto sptr = static_cast<uint8_t *>(ptr) + sect->offset;
                        if (sect->offset > sourceSize || sect->size > sourceSize - sect->offset) {
                            return;
                        }
                        vmsegment = (vm_address_t)scmd->vmaddr;
                        vmsection = (vm_address_t)sect->addr;
                        sectionptr = sptr;
                        sectionSize = static_cast<size_t>(sect->size);
                        return;
                    }

                    sect++;
                }
            }
        }

        if (cmd->cmdsize == 0) return;
        reinterpret_cast<uintptr_t &>(cmd) += cmd->cmdsize;
    }
}

// ---- MachInfo::getAddressSlots(), with the header and the first and last sections as numbers ----

struct Slots {
    mach_vm_address_t address_slots = 0;
    mach_vm_address_t address_slots_end = 0;
};

static bool getAddressSlots(Slots &s, uint64_t hdr, uint32_t sizeofcmds, uint64_t first_addr, uint64_t last_addr, uint64_t last_size, uint64_t vmaddr, uint64_t vmsize) {
    mach_vm_address_t last_slot_start = 0;
    mach_vm_address_t last_slot_end = 0;

    // First space is between the mach load commands and first section (usually __text)
    if (first_addr < hdr + sizeof(mach_header_64) + sizeofcmds) {
        return false;
    }

    s.address_slots = hdr + sizeof(mach_header_64) + sizeofcmds;
    s.address_slots_end = first_addr;

    // Second potential space is between the last section and the end of the segment
    last_slot_start = last_addr + last_size;
    last_slot_end = vmaddr + vmsize;

    if (last_slot_start > vmaddr &&
        (last_slot_end - last_slot_start) > (s.address_slots_end - s.address_slots)) {
        s.address_slots = last_slot_start;
        s.address_slots_end = last_slot_end;
    }

    return true;
}

} // namespace ref

#endif
