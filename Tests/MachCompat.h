// The Mach-O structures and constants that kern_mach.cpp uses, defined here so the host tests build without the
// kernel headers (the layouts are those of <mach-o/loader.h>, <mach-o/fat.h> and <mach-o/nlist.h>).

#ifndef MACH_COMPAT_H
#define MACH_COMPAT_H

#include <stddef.h>
#include <stdint.h>

#define MH_MAGIC 0xfeedfaceu
#define MH_MAGIC_64 0xfeedfacfu
#define FAT_MAGIC 0xcafebabeu
#define FAT_CIGAM 0xbebafecau
#define LC_SEGMENT 0x1u
#define LC_SYMTAB 0x2u
#define LC_SEGMENT_64 0x19u
#define LC_UUID 0x1bu
#define N_STAB 0xe0
#define MH_OBJECT 0x1u
#define CPU_TYPE_X86_64 ((int32_t) 0x01000007)
#define CPU_TYPE_I386 ((int32_t) 7)
#define CPU_TYPE_ARM64 ((int32_t) 0x0100000c)

struct mach_header { uint32_t magic; int32_t cputype, cpusubtype; uint32_t filetype, ncmds, sizeofcmds, flags; };
struct mach_header_64 { uint32_t magic; int32_t cputype, cpusubtype; uint32_t filetype, ncmds, sizeofcmds, flags, reserved; };
struct load_command { uint32_t cmd, cmdsize; };
struct segment_command { uint32_t cmd, cmdsize; char segname[16]; uint32_t vmaddr, vmsize, fileoff, filesize; int32_t maxprot, initprot; uint32_t nsects, flags; };
struct segment_command_64 { uint32_t cmd, cmdsize; char segname[16]; uint64_t vmaddr, vmsize, fileoff, filesize; int32_t maxprot, initprot; uint32_t nsects, flags; };
struct section { char sectname[16], segname[16]; uint32_t addr, size, offset, align, reloff, nreloc, flags, reserved1, reserved2; };
struct section_64 { char sectname[16], segname[16]; uint64_t addr, size; uint32_t offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3; };
struct symtab_command { uint32_t cmd, cmdsize, symoff, nsyms, stroff, strsize; };
struct uuid_command { uint32_t cmd, cmdsize; uint8_t uuid[16]; };
struct nlist { union { uint32_t n_strx; } n_un; uint8_t n_type, n_sect; int16_t n_desc; uint32_t n_value; };
struct nlist_64 { union { uint32_t n_strx; } n_un; uint8_t n_type, n_sect; uint16_t n_desc; uint64_t n_value; };
struct fat_header { uint32_t magic, nfat_arch; };
struct fat_arch { int32_t cputype, cpusubtype; uint32_t offset, size, align; };

static_assert(sizeof(mach_header) == 28 && sizeof(mach_header_64) == 32 && sizeof(load_command) == 8, "mach header layout");
static_assert(sizeof(segment_command) == 56 && sizeof(segment_command_64) == 72, "segment layout");
static_assert(sizeof(section) == 68 && sizeof(section_64) == 80, "section layout");
static_assert(sizeof(symtab_command) == 24 && sizeof(uuid_command) == 24 && sizeof(nlist) == 12 && sizeof(nlist_64) == 16, "command layout");
static_assert(sizeof(fat_header) == 8 && sizeof(fat_arch) == 20, "fat layout");

#endif
