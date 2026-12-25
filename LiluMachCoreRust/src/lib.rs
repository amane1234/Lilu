//! Lilu's Mach-O parsing (the reading parts of MachInfo in kern_mach.cpp) in Rust, with the C ABI of
//! kern_mach_core.h, and the LZVN and LZSS decoders of Compression::decompress() (lzvn.rs, lzss.rs, with the C
//! ABI of kern_compression_core.h). `no_std`, no allocation, no globals; the object needs nothing from the kernel
//! except memcmp/memset/memcpy. `panic=abort` with a trapping panic handler.
//!
//! This is the only implementation: the kext links it for x86_64 and for i386. The structures that depend on the
//! word size of the image are selected with `is64`, so that a 64-bit host can test the 32-bit ones too.
//!
//! The image is untrusted. Every field is read with `read_unaligned` and only after the structure that holds it was
//! checked to lie inside the buffer. Alignment checks of the C++ (isAligned on the address of a load command) are
//! kept: they look at the real address, not at an offset. Positions are offsets into the buffer and are compared as
//! what is left of it, never as a sum of addresses: these overflow in the 32-bit kernel.
//!
//! Differences from the C++ that this port was written to have (each is a case the C++ read memory it should
//! not, or looped without progress); tests/MachDiff.cpp classifies them and requires the same result everywhere else:
//!   - a segment, symtab or uuid command whose structure does not fit in the buffer (cmdsize smaller than the
//!     structure, command at the very end) used to be read past the end; it stops the walk now
//!   - a load command with cmdsize 0 used to be evaluated ncmds times (up to 4 billion); the walk ends at it
//!   - findSectionBounds() on a header with an unknown magic used to read the header bytes as load commands; it finds nothing
//!   - an undefined symbol without a value (a reference to another binary) used to be found with the address 0, which
//!     became the bare slide; it is skipped now
//!   - getAddressSlots(): a segment end below the last section's end used to wrap and win the comparison; it is skipped

// `fuzzing` is set by cargo-fuzz (fuzz/): the crate then links into a std binary and uses its panic handler
#![cfg_attr(not(any(test, fuzzing)), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::{c_char, c_int};
use core::ptr::read_unaligned;

pub mod lzss;
pub mod lzvn;

/// The decoders of Compression::decompress() (kern_compression_core.h). dst must hold dst_size writable bytes
/// and src src_size readable bytes; either pointer may be NULL when its size is 0. Returns the bytes written.
#[no_mangle]
pub unsafe extern "C" fn lilu_lzvn_decode(dst: *mut u8, dst_size: usize, src: *const u8, src_size: usize) -> usize {
    match buffers(dst, dst_size, src, src_size) {
        Some((d, s)) => lzvn::decode(d, s),
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn lilu_lzss_decode(dst: *mut u8, dst_size: usize, src: *const u8, src_size: usize) -> usize {
    match buffers(dst, dst_size, src, src_size) {
        Some((d, s)) => lzss::decode(d, s),
        None => 0,
    }
}

unsafe fn buffers<'a>(dst: *mut u8, dst_size: usize, src: *const u8, src_size: usize) -> Option<(&'a mut [u8], &'a [u8])> {
    if dst.is_null() || src.is_null() || dst_size == 0 || src_size == 0 {
        return None;
    }
    // The destination is often fresh kalloc memory. The decoders only read destination bytes they wrote before.
    Some((core::slice::from_raw_parts_mut(dst, dst_size), core::slice::from_raw_parts(src, src_size)))
}

pub const LILU_MACH_HEADER_INVALID: c_int = 0;
pub const LILU_MACH_HEADER_NATIVE: c_int = 1;
pub const LILU_MACH_HEADER_FAT: c_int = 2;
pub const LILU_MACH_HEADER_COMPRESSED: c_int = 3;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;

const MACH_HEADER: usize = 28;
const MACH_HEADER_64: usize = 32;
const FAT_HEADER: usize = 8;
const FAT_ARCH: usize = 20;
const LOAD_COMMAND: usize = 8;
const SEGMENT_COMMAND: usize = 56;
const SEGMENT_COMMAND_64: usize = 72;
const SECTION: usize = 68;
const SECTION_64: usize = 80;
const SYMTAB_COMMAND: usize = 24;
const UUID_COMMAND: usize = 24;
const NLIST: usize = 12;
const NLIST_64: usize = 16;
const MH_OBJECT: u32 = 0x1;
const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_UNDF: u8 = 0x00;

/// the header of an image is read as a buffer of this size (MachInfo::HeaderSize), a fat header must fit it
const FILETYPE_OFFSET: usize = 12;
const NCMDS_OFFSET: usize = 16;

#[cfg(not(any(test, fuzzing)))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Nothing above should panic. Should one slip in, trap (a kernel panic with a fault address) instead of hanging.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    unsafe {
        core::arch::asm!("ud2", options(noreturn))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    loop {}
}

#[inline(always)]
unsafe fn rd8(base: *const u8, off: usize) -> u8 {
    *base.add(off)
}
#[inline(always)]
unsafe fn rd32(base: *const u8, off: usize) -> u32 {
    read_unaligned(base.add(off) as *const u32)
}
#[inline(always)]
unsafe fn rd64(base: *const u8, off: usize) -> u64 {
    read_unaligned(base.add(off) as *const u64)
}

/// The word of the image: 64 bits, or 32 bits extended to 64
#[inline(always)]
unsafe fn rdword(base: *const u8, off: usize, is64: bool) -> u64 {
    if is64 {
        rd64(base, off)
    } else {
        rd32(base, off) as u64
    }
}

/// Whether len bytes at off lie in a buffer of size bytes
#[inline(always)]
fn fits(size: usize, off: usize, len: usize) -> bool {
    off <= size && len <= size - off
}

/// isAligned(load_command *): the address, not the offset
#[inline(always)]
fn aligned4(p: *const u8) -> bool {
    (p as usize) & 3 == 0
}

/// strncmp(field, name, 16) == 0 for a 16-byte name field of a Mach-O structure (not NUL terminated when full)
unsafe fn name16_eq(field: *const u8, name: *const c_char) -> bool {
    let name = name as *const u8;
    let mut i = 0;
    while i < 16 {
        let a = *field.add(i);
        let b = *name.add(i);
        if a != b {
            return false;
        }
        if a == 0 {
            return true;
        }
        i += 1;
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_classify_header(
    buffer: *const u8,
    header_size: usize,
    off: i64,
    native_magic: u32,
    native_cpu: i32,
    compression_magic: u32,
    slice_offset: *mut u32,
) -> c_int {
    if !aligned4(buffer) || header_size < FAT_HEADER {
        return LILU_MACH_HEADER_INVALID;
    }

    let magic = rd32(buffer, 0);
    if magic == native_magic {
        return LILU_MACH_HEADER_NATIVE;
    }
    if magic == FAT_CIGAM || magic == FAT_MAGIC {
        if off != 0 {
            return LILU_MACH_HEADER_INVALID; // fat found a recursion
        }

        let swap = magic == FAT_CIGAM;
        let mut num = rd32(buffer, 4);
        if swap {
            num = num.swap_bytes();
        }
        if num as usize > header_size.saturating_sub(FAT_ARCH) / FAT_ARCH {
            return LILU_MACH_HEADER_INVALID; // invalid fat arch count
        }

        for i in 0..num as usize {
            let arch = FAT_HEADER + i * FAT_ARCH;
            let mut cpu = rd32(buffer, arch);
            if swap {
                cpu = cpu.swap_bytes();
            }
            if cpu as i32 == native_cpu {
                let mut offset = rd32(buffer, arch + 8);
                if swap {
                    offset = offset.swap_bytes();
                }
                *slice_offset = offset;
                return LILU_MACH_HEADER_FAT;
            }
        }
        return LILU_MACH_HEADER_INVALID;
    }
    if compression_magic != 0 && magic == compression_magic {
        return LILU_MACH_HEADER_COMPRESSED;
    }
    LILU_MACH_HEADER_INVALID
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct lilu_mach_header_info {
    pub have_text: u8,
    pub have_linkedit: u8,
    pub have_symtab: u8,
    pub reserved: u8,
    pub symboltable_fileoff: u32,
    pub symboltable_nr_symbols: u32,
    pub stringtable_fileoff: u32,
    pub stringtable_size: u32,
    /// u64 is aligned to 4 bytes on i386, this makes the layout the same everywhere
    pub reserved2: u32,
    pub disk_text_addr: u64,
    pub sym_fileoff: u64,
    pub sym_size: u64,
}

const _: () = assert!(core::mem::size_of::<lilu_mach_header_info>() == 48);

/// Walks the load commands of a header in a buffer of header_size bytes. The command at the offset given to `visit`
/// has passed the checks of the C++ (aligned, its 8 byte header and cmdsize inside the buffer); the caller does what
/// it wants with it. Returns false at the first command that fails them.
unsafe fn walk_commands(header: *const u8, header_size: usize, is64: bool, mut visit: impl FnMut(usize, u32) -> bool) -> bool {
    let mut off = if is64 { MACH_HEADER_64 } else { MACH_HEADER };
    if header_size < off {
        return false;
    }
    for _ in 0..rd32(header, NCMDS_OFFSET) {
        if !aligned4(header.add(off)) || !fits(header_size, off, LOAD_COMMAND) {
            return false;
        }
        let cmd = rd32(header, off);
        let cmdsize = rd32(header, off + 4) as usize;
        if !fits(header_size, off, cmdsize) || !visit(off, cmd) {
            return false;
        }
        if cmdsize == 0 {
            // the same command again ncmds times would change nothing
            break;
        }
        off += cmdsize;
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_process_header(header: *const u8, header_size: usize, is64: bool, info: *mut lilu_mach_header_info) -> bool {
    let info = &mut *info;
    let (segment, segment_size) = if is64 { (LC_SEGMENT_64, SEGMENT_COMMAND_64) } else { (LC_SEGMENT, SEGMENT_COMMAND) };
    // offsets of vmaddr, fileoff and filesize
    let (vmaddr, fileoff, filesize) = if is64 { (24, 40, 48) } else { (24, 32, 36) };
    let complete = walk_commands(header, header_size, is64, |off, cmd| {
        let addr = header.add(off);
        if cmd == segment {
            if !fits(header_size, off, segment_size) {
                return false;
            }
            if name16_eq(addr.add(8), b"__TEXT\0".as_ptr() as *const c_char) {
                info.have_text = 1;
                info.disk_text_addr = rdword(addr, vmaddr, is64);
            } else if name16_eq(addr.add(8), b"__LINKEDIT\0".as_ptr() as *const c_char) {
                info.have_linkedit = 1;
                info.sym_fileoff = rdword(addr, fileoff, is64);
                info.sym_size = rdword(addr, filesize, is64);
            }
        } else if cmd == LC_SYMTAB {
            if !fits(header_size, off, SYMTAB_COMMAND) {
                return false;
            }
            info.have_symtab = 1;
            info.symboltable_fileoff = rd32(addr, 8);
            info.symboltable_nr_symbols = rd32(addr, 12);
            info.stringtable_fileoff = rd32(addr, 16);
            info.stringtable_size = rd32(addr, 20);
        }
        true
    });

    // A 32-bit MH_OBJECT (a kext) has no __LINKEDIT: take the area that holds the symbol and the string tables
    if complete && !is64 && rd32(header, FILETYPE_OFFSET) == MH_OBJECT && info.symboltable_fileoff != 0 && info.sym_fileoff == 0 {
        let (sym, strings) = (info.symboltable_fileoff as u64, info.stringtable_fileoff as u64);
        info.have_linkedit = 1;
        if sym < strings {
            info.sym_fileoff = sym;
            info.sym_size = strings - sym + info.stringtable_size as u64;
        } else {
            info.sym_fileoff = strings;
            info.sym_size = sym - strings + info.symboltable_nr_symbols as u64 * NLIST as u64;
        }
    }
    complete
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_find_uuid(header: *const u8, header_size: usize, is64: bool) -> *const u8 {
    if header.is_null() {
        return core::ptr::null();
    }
    let mut found: *const u8 = core::ptr::null();
    // the walk reports a malformed command as false; a UUID found before it is returned, as before
    let _ = walk_commands(header, header_size, is64, |off, cmd| {
        if cmd == LC_UUID {
            if fits(header_size, off, UUID_COMMAND) {
                found = header.add(off + 8);
            }
            return false;
        }
        true
    });
    found
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_solve_symbol(
    sym_buf: *const u8,
    sym_size: usize,
    sym_fileoff: u64,
    symtab_fileoff: u32,
    nr_symbols: u32,
    strtab_fileoff: u32,
    is64: bool,
    symbol: *const c_char,
    value: *mut u64,
) -> bool {
    if sym_buf.is_null() || symbol.is_null() {
        return false;
    }

    // The file offsets are relative to the whole image, the buffer starts at sym_fileoff of it. An offset below
    // sym_fileoff wraps to a huge one: the C++ rejected a table or string pointer that fell before the buffer
    // (the wrapped pointer compared below sym_buf), and one that fell behind its end finds nothing either way.
    let nlist_off = (symtab_fileoff as u64).wrapping_sub(sym_fileoff);
    let str_off = (strtab_fileoff as u64).wrapping_sub(sym_fileoff);
    let size = sym_size as u64;
    let nlist_size = if is64 { NLIST_64 as u64 } else { NLIST as u64 };
    if nlist_off > u64::MAX - size.max(1) || str_off > u64::MAX - size.max(1) {
        return false;
    }

    for i in 0..nr_symbols as u64 {
        // the C++ stops at the first symbol table entry that does not fit in the buffer
        let entry = match nlist_off.checked_add(i * nlist_size) {
            Some(e) if e.checked_add(nlist_size).is_some_and(|end| end <= size) => e,
            _ => return false,
        };
        let nlist = sym_buf.add(entry as usize);
        let n_strx = rd32(nlist, 0) as u64;
        let n_type = rd8(nlist, 4);
        if n_type & N_STAB != 0 {
            continue;
        }
        // an undefined symbol is only a reference to another binary and has no address here
        if n_type & N_TYPE == N_UNDF && rdword(nlist, 8, is64) == 0 {
            continue;
        }
        // compare with the NUL terminated name; the string, NUL included, has to lie in the buffer
        let str_at = match str_off.checked_add(n_strx) {
            Some(s) if s < size => s,
            _ => continue,
        };
        let mut j = 0usize;
        loop {
            if str_at + j as u64 >= size {
                break;
            }
            let a = *sym_buf.add(str_at as usize + j);
            let b = *symbol.add(j) as u8;
            if a != b {
                break;
            }
            if b == 0 {
                *value = rdword(nlist, 8, is64);
                return true;
            }
            j += 1;
        }
    }
    false
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct lilu_mach_section {
    pub found: u8,
    pub reserved: [u8; 7],
    pub vmsegment: u64,
    pub vmsection: u64,
    pub section_offset: u64,
    pub section_size: u64,
}

const _: () = assert!(core::mem::size_of::<lilu_mach_section>() == 40);

const HEADER_SIZE: usize = 0x2000; // MachInfo::HeaderSize: two 4 KiB pages

unsafe fn find_section(
    ptr: *const u8,
    source_size: usize,
    segment_name: *const c_char,
    section_name: *const c_char,
    cpu: i32,
    out: &mut lilu_mach_section,
) {
    if !aligned4(ptr) || source_size < HEADER_SIZE {
        return;
    }

    let magic = rd32(ptr, 0);
    let cmd_start = if magic == MH_MAGIC_64 {
        MACH_HEADER_64
    } else if magic == MH_MAGIC {
        MACH_HEADER
    } else if magic == FAT_CIGAM || magic == FAT_MAGIC {
        if cpu == 0 {
            return; // fat recursion
        }
        let swap = magic == FAT_CIGAM;
        let mut num = rd32(ptr, 4);
        if swap {
            num = num.swap_bytes();
        }
        if (num as u64) * FAT_ARCH as u64 > (HEADER_SIZE - FAT_ARCH) as u64 {
            return;
        }
        for i in 0..num as usize {
            let farch = FAT_HEADER + i * FAT_ARCH;
            let mut rcpu = rd32(ptr, farch);
            if swap {
                rcpu = rcpu.swap_bytes();
            }
            if rcpu as i32 == cpu {
                let mut off = rd32(ptr, farch + 8);
                let mut sz = rd32(ptr, farch + 12);
                if swap {
                    off = off.swap_bytes();
                    sz = sz.swap_bytes();
                }
                if off as u64 + sz as u64 > source_size as u64 {
                    return;
                }
                let mut inner = lilu_mach_section { found: 0, reserved: [0; 7], vmsegment: 0, vmsection: 0, section_offset: 0, section_size: 0 };
                find_section(ptr.add(off as usize), source_size - off as usize, segment_name, section_name, 0, &mut inner);
                if inner.found != 0 {
                    *out = inner;
                    // relative to the slice; make it relative to this image
                    out.section_offset += off as u64;
                }
                break;
            }
        }
        return;
    } else {
        return; // not a Mach-O image
    };

    let mut at = cmd_start;
    for _ in 0..rd32(ptr, NCMDS_OFFSET) {
        let cmd = ptr.add(at);
        if !aligned4(cmd) || !fits(source_size, at, LOAD_COMMAND) {
            return;
        }
        let kind = rd32(cmd, 0);
        let cmdsize = rd32(cmd, 4) as usize;
        if !fits(source_size, at, cmdsize) {
            return;
        }

        if kind == LC_SEGMENT || kind == LC_SEGMENT_64 {
            // sizes of the structures, then offsets of nsects in the command and of size and offset in a section
            let is64 = kind == LC_SEGMENT_64;
            let (command, section, nsects_at, size_at, offset_at) =
                if is64 { (SEGMENT_COMMAND_64, SECTION_64, 64, 40, 48) } else { (SEGMENT_COMMAND, SECTION, 48, 36, 40) };
            if !fits(source_size, at, command) {
                return;
            }
            if name16_eq(cmd.add(8), segment_name) {
                let nsects = rd32(cmd, nsects_at);
                if nsects as u64 * section as u64 > (source_size - at - command) as u64 {
                    return;
                }
                for s in 0..nsects as usize {
                    let sect = cmd.add(command + s * section);
                    if name16_eq(sect, section_name) {
                        let offset = rd32(sect, offset_at) as u64;
                        let size = rdword(sect, size_at, is64);
                        if offset.checked_add(size).is_none_or(|e| e > source_size as u64) {
                            return;
                        }
                        out.found = 1;
                        out.vmsegment = rdword(cmd, 24, is64);
                        out.vmsection = rdword(sect, 32, is64);
                        out.section_offset = offset;
                        out.section_size = size;
                        return;
                    }
                }
            }
        }

        if cmdsize == 0 {
            return; // the same command again would give the same answer
        }
        at += cmdsize;
    }
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_find_section_bounds(
    ptr: *const u8,
    source_size: usize,
    segment_name: *const c_char,
    section_name: *const c_char,
    cpu: i32,
    out: *mut lilu_mach_section,
) {
    *out = lilu_mach_section { found: 0, reserved: [0; 7], vmsegment: 0, vmsection: 0, section_offset: 0, section_size: 0 };
    find_section(ptr, source_size, segment_name, section_name, cpu, &mut *out);
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_address_slots(
    header: u64,
    sizeofcmds: u32,
    first_section_addr: u64,
    last_section_addr: u64,
    last_section_size: u64,
    segment_vmaddr: u64,
    segment_vmsize: u64,
    slots_start: *mut u64,
    slots_end: *mut u64,
) -> bool {
    let cmds_end = header.wrapping_add(MACH_HEADER_64 as u64).wrapping_add(sizeofcmds as u64);

    // First space is between the mach load commands and first section (usually __text)
    if first_section_addr < cmds_end {
        return false;
    }
    let mut start = cmds_end;
    let mut end = first_section_addr;

    // Second potential space is between the last section and the end of the segment
    let last_slot_start = last_section_addr.wrapping_add(last_section_size);
    let last_slot_end = segment_vmaddr.wrapping_add(segment_vmsize);

    if last_slot_start > segment_vmaddr && last_slot_end > last_slot_start && last_slot_end - last_slot_start > end - start {
        start = last_slot_start;
        end = last_slot_end;
    }

    *slots_start = start;
    *slots_end = end;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots() {
        let (mut a, mut b) = (0, 0);
        unsafe {
            // 0x1000 header, 0x100 of commands, first section at 0x1200: slot 0x1120..0x1200
            assert!(lilu_mach_address_slots(0x1000, 0x100, 0x1200, 0x2000, 0x100, 0x1000, 0x1100, &mut a, &mut b));
            assert_eq!((a, b), (0x1120, 0x1200));
            // the end of the segment leaves more room than the start
            assert!(lilu_mach_address_slots(0x1000, 0x100, 0x1200, 0x2000, 0x100, 0x1000, 0x4000, &mut a, &mut b));
            assert_eq!((a, b), (0x2100, 0x5000));
            assert!(!lilu_mach_address_slots(0x1000, 0x100, 0x1100, 0x2000, 0x100, 0x1000, 0x4000, &mut a, &mut b));
            // a segment end before the last section's end: no wrap
            assert!(lilu_mach_address_slots(0x1000, 0x100, 0x1200, 0x9000, 0x100, 0x1000, 0x2000, &mut a, &mut b));
            assert_eq!((a, b), (0x1120, 0x1200));
        }
    }

    fn put32(v: &mut [u8], off: usize, x: u32) {
        v[off..off + 4].copy_from_slice(&x.to_ne_bytes());
    }

    #[repr(align(16))]
    struct Image([u8; HEADER_SIZE]);

    fn info() -> lilu_mach_header_info {
        unsafe { core::mem::zeroed() }
    }

    /// A 32-bit header with one unnamed segment that has a __text section, a symbol table and a UUID
    fn image32(filetype: u32) -> Image {
        let mut v = Image([0; HEADER_SIZE]);
        let b = &mut v.0;
        for (i, x) in [MH_MAGIC, 7, 3, filetype, 3, 0, 0].iter().enumerate() {
            put32(b, i * 4, *x);
        }
        let seg = MACH_HEADER;
        put32(b, seg, LC_SEGMENT);
        put32(b, seg + 4, (SEGMENT_COMMAND + SECTION) as u32);
        put32(b, seg + 24, 0x1000); // vmaddr
        put32(b, seg + 48, 1); // nsects
        let sect = seg + SEGMENT_COMMAND;
        b[sect..sect + 6].copy_from_slice(b"__text");
        put32(b, sect + 32, 0x1100);
        put32(b, sect + 36, 0x40);
        put32(b, sect + 40, 0x200);
        let sym = sect + SECTION;
        for (i, x) in [LC_SYMTAB, SYMTAB_COMMAND as u32, 0x400, 2, 0x418, 0x20].iter().enumerate() {
            put32(b, sym + i * 4, *x);
        }
        let uuid = sym + SYMTAB_COMMAND;
        put32(b, uuid, LC_UUID);
        put32(b, uuid + 4, UUID_COMMAND as u32);
        b[uuid + 8..uuid + 24].fill(0xab);
        // undefined "_foo", then a defined one
        b[0x400 + 4] = 0x01;
        b[0x40c + 4] = 0x0f;
        put32(b, 0x40c + 8, 0x1234);
        b[0x418..0x41c].copy_from_slice(b"_foo");
        v
    }

    #[test]
    fn image_32bit() {
        let img = image32(MH_OBJECT);
        let p = img.0.as_ptr();
        unsafe {
            let mut i = info();
            assert!(lilu_mach_process_header(p, HEADER_SIZE, false, &mut i));
            assert_eq!((i.have_linkedit, i.sym_fileoff, i.sym_size), (1, 0x400, 0x38));
            assert_eq!((i.symboltable_nr_symbols, i.stringtable_fileoff), (2, 0x418));

            let mut value = 0;
            let name = b"_foo\0".as_ptr() as *const c_char;
            assert!(lilu_mach_solve_symbol(p.add(0x400), 0x38, 0x400, 0x400, 2, 0x418, false, name, &mut value));
            assert_eq!(value, 0x1234);
            assert!(!lilu_mach_solve_symbol(p.add(0x400), 0x38, 0x400, 0x400, 1, 0x418, false, name, &mut value));

            let uuid = lilu_mach_find_uuid(p, HEADER_SIZE, false);
            assert!(!uuid.is_null() && *uuid == 0xab && *uuid.add(15) == 0xab);

            let mut s: lilu_mach_section = core::mem::zeroed();
            let (seg, sect) = (b"\0".as_ptr() as *const c_char, b"__text\0".as_ptr() as *const c_char);
            lilu_mach_find_section_bounds(p, HEADER_SIZE, seg, sect, 0, &mut s);
            assert_eq!((s.found, s.vmsegment, s.vmsection, s.section_offset, s.section_size), (1, 0x1000, 0x1100, 0x200, 0x40));

            // only an object file goes without __LINKEDIT
            let exec = image32(2);
            let mut i = info();
            assert!(lilu_mach_process_header(exec.0.as_ptr(), HEADER_SIZE, false, &mut i));
            assert_eq!((i.have_linkedit, i.have_symtab), (0, 1));
        }
    }

    /// Sizes that overflow a 32-bit address when added to it
    #[test]
    fn huge_sizes() {
        unsafe {
            let name = b"\0".as_ptr() as *const c_char;
            let sect = b"__text\0".as_ptr() as *const c_char;
            let seg = MACH_HEADER;
            for (at, x) in [(seg + 4, 0xffff_fffc), (seg + 48, 0xffff_ffff), (seg + SEGMENT_COMMAND + 36, 0xffff_fff0), (seg + SEGMENT_COMMAND + 40, 0xffff_fff0)] {
                let mut img = image32(MH_OBJECT);
                put32(&mut img.0, at, x);
                let mut s: lilu_mach_section = core::mem::zeroed();
                lilu_mach_find_section_bounds(img.0.as_ptr(), HEADER_SIZE, name, sect, 0, &mut s);
                assert_eq!(s.found, 0, "{at}");
            }
            let mut img = image32(MH_OBJECT);
            put32(&mut img.0, seg + 4, 0xffff_fffc);
            assert!(!lilu_mach_process_header(img.0.as_ptr(), HEADER_SIZE, false, &mut info()));
            assert!(lilu_mach_find_uuid(img.0.as_ptr(), HEADER_SIZE, false).is_null());
        }
    }

    #[test]
    fn name_compare() {
        unsafe {
            let field = *b"__TEXT\0\0\0\0\0\0\0\0\0\0";
            assert!(name16_eq(field.as_ptr(), b"__TEXT\0".as_ptr() as *const c_char));
            assert!(!name16_eq(field.as_ptr(), b"__TEXTX\0".as_ptr() as *const c_char));
            let full = *b"0123456789abcdef";
            assert!(name16_eq(full.as_ptr(), b"0123456789abcdefXYZ\0".as_ptr() as *const c_char));
        }
    }
}
