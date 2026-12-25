//
//  kern_mach_core.h
//  Lilu
//
//  The parts of MachInfo (kern_mach.cpp) that read a Mach-O image: the fat header check, the load commands
//  that locate __TEXT, __LINKEDIT and the symbol table, the LC_UUID command, section lookup and symbol lookup.
//  They work on a buffer and numbers only and are implemented in Rust (LiluMachCoreRust/src/lib.rs) for both x86_64
//  and i386. is64 selects the structures of 64-bit or of 32-bit images;
//  Tests/MachReference.hpp holds the code they replaced and Tests/MachDiff.cpp compares the two.
//
//  Everything in the image is untrusted: a load command is read only after a check that it lies in the
//  buffer, and a malformed header stops the walk (what was found before it stays valid, as before).
//

#ifndef kern_mach_core_h
#define kern_mach_core_h

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What readMachHeader() found in the first bytes of an image */
#define LILU_MACH_HEADER_INVALID    0
#define LILU_MACH_HEADER_NATIVE     1 /* a Mach-O header of the native cpu: the image starts at the read offset */
#define LILU_MACH_HEADER_FAT        2 /* a fat header: the native slice starts at *slice_offset */
#define LILU_MACH_HEADER_COMPRESSED 3 /* compression_magic: the caller decompresses */

/* buffer holds header_size bytes read at file offset off (0 for the first read). */
int lilu_mach_classify_header(const uint8_t* buffer, size_t header_size, int64_t off, uint32_t native_magic,
                              int32_t native_cpu, uint32_t compression_magic, uint32_t* slice_offset);

/* The fields that processMachHeader() takes from the load commands. A field is only valid
 * when its have_ flag is set; when several commands of a kind exist the last one counts. */
typedef struct {
    uint8_t have_text;      /* __TEXT: disk_text_addr */
    uint8_t have_linkedit;  /* __LINKEDIT: sym_fileoff, sym_size */
    uint8_t have_symtab;    /* LC_SYMTAB: the four values below */
    uint8_t reserved;
    uint32_t symboltable_fileoff;
    uint32_t symboltable_nr_symbols;
    uint32_t stringtable_fileoff;
    uint32_t stringtable_size;
    uint32_t reserved2;     /* uint64_t is aligned to 4 bytes on i386, keep the layout the same */
    uint64_t disk_text_addr;
    uint64_t sym_fileoff;
    uint64_t sym_size;
} lilu_mach_header_info;

/* A 32-bit MH_OBJECT has no __LINKEDIT, its symbol and string tables are reported as one.
 * Returns false when the walk stopped at a malformed command; what was found before it is in *info. */
bool lilu_mach_process_header(const uint8_t* header, size_t header_size, bool is64, lilu_mach_header_info* info);

/* The 16 bytes of the LC_UUID command of a header, or NULL */
const uint8_t* lilu_mach_find_uuid(const uint8_t* header, size_t header_size, bool is64);

/* The symbol with the given name in the symbol buffer (a copy of __LINKEDIT that starts at file offset
 * sym_fileoff and is sym_size bytes long): its n_value, without any slide. false when not found. Undefined
 * symbols without a value are only references to other binaries and are not found. */
bool lilu_mach_solve_symbol(const uint8_t* sym_buf, size_t sym_size, uint64_t sym_fileoff, uint32_t symtab_fileoff,
                            uint32_t nr_symbols, uint32_t strtab_fileoff, bool is64, const char* symbol, uint64_t* value);

typedef struct {
    uint8_t found;
    uint8_t reserved[7];
    uint64_t vmsegment;
    uint64_t vmsection;
    uint64_t section_offset; /* from the start of the image passed in */
    uint64_t section_size;
} lilu_mach_section;

/* findSectionBounds(): a section of a 32 or 64-bit image, or of the slice of cpu in a fat image */
void lilu_mach_find_section_bounds(const uint8_t* ptr, size_t source_size, const char* segment_name,
                                   const char* section_name, int32_t cpu, lilu_mach_section* out);

/* getAddressSlots(): the free space for medium jumps, from the numbers of the header and the segment's first and
 * last sections. false when the first section starts inside the load commands. */
bool lilu_mach_address_slots(uint64_t header, uint32_t sizeofcmds, uint64_t first_section_addr,
                             uint64_t last_section_addr, uint64_t last_section_size, uint64_t segment_vmaddr,
                             uint64_t segment_vmsize, uint64_t* slots_start, uint64_t* slots_end);

#ifdef __cplusplus
}
#endif

#endif /* kern_mach_core_h */
