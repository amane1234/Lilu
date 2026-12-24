//! Lilu's Mach-O parsing (the reading parts of MachInfo in kern_mach.cpp) in Rust, with the C ABI of
//! kern_mach_core.h, and the LZVN and LZSS decoders of Compression::decompress() (lzvn.rs, lzss.rs, with the C
//! ABI of kern_compression_core.h). `no_std`, no allocation, no globals; the object needs nothing from the kernel
//! except memcmp/memset/memcpy. `panic=abort` with a trapping panic handler.
//!
//! The image is untrusted. Every field is read with `read_unaligned` and only after the structure that holds it was
//! checked to lie inside the buffer. Alignment checks of the C++ (isAligned on the address of a load command) are
//! kept: they look at the real address, not at an offset.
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
const NLIST_64: usize = 16;
const N_STAB: u8 = 0xe0;
const N_TYPE: u8 = 0x0e;
const N_UNDF: u8 = 0x00;

/// the header of an image is read as a buffer of this size (MachInfo::HeaderSize), a fat header must fit it
const NCMDS_OFFSET: usize = 16;

#[cfg(not(any(test, fuzzing)))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // Nothing above should panic. Should one slip in, trap (a kernel panic with a fault address) instead of hanging.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("ud2", options(noreturn))
    }
    #[cfg(not(target_arch = "x86_64"))]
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
    pub disk_text_addr: u64,
    pub sym_fileoff: u64,
    pub sym_size: u64,
}

const _: () = assert!(core::mem::size_of::<lilu_mach_header_info>() == 48);

/// Walks the load commands of a 64-bit header in a buffer of header_size bytes. The command at `addr` has
/// passed the checks of the C++ (aligned, its 8 byte header and cmdsize inside the buffer); the caller does what it
/// wants with it. Returns false at the first command that fails them.
unsafe fn walk_commands(header: *const u8, header_size: usize, mut visit: impl FnMut(*const u8, u32, u32) -> bool) -> bool {
    if header_size < MACH_HEADER_64 {
        return false;
    }
    let ncmds = rd32(header, NCMDS_OFFSET);
    let end = header as usize + header_size;
    let mut addr = header.add(MACH_HEADER_64);
    for _ in 0..ncmds {
        if !aligned4(addr) {
            return false;
        }
        let a = addr as usize;
        if a + LOAD_COMMAND > end {
            return false;
        }
        let cmd = rd32(addr, 0);
        let cmdsize = rd32(addr, 4);
        if a + cmdsize as usize > end {
            return false;
        }
        if !visit(addr, cmd, cmdsize) {
            return false;
        }
        if cmdsize == 0 {
            // the same command again ncmds times would change nothing
            break;
        }
        addr = addr.add(cmdsize as usize);
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_process_header(header: *const u8, header_size: usize, info: *mut lilu_mach_header_info) -> bool {
    let end = header as usize + header_size;
    let info = &mut *info;
    walk_commands(header, header_size, |addr, cmd, _| {
        let a = addr as usize;
        if cmd == LC_SEGMENT_64 {
            if a + SEGMENT_COMMAND_64 > end {
                return false;
            }
            if name16_eq(addr.add(8), b"__TEXT\0".as_ptr() as *const c_char) {
                info.have_text = 1;
                info.disk_text_addr = rd64(addr, 24);
            } else if name16_eq(addr.add(8), b"__LINKEDIT\0".as_ptr() as *const c_char) {
                info.have_linkedit = 1;
                info.sym_fileoff = rd64(addr, 40);
                info.sym_size = rd64(addr, 48);
            }
        } else if cmd == LC_SYMTAB {
            if a + SYMTAB_COMMAND > end {
                return false;
            }
            info.have_symtab = 1;
            info.symboltable_fileoff = rd32(addr, 8);
            info.symboltable_nr_symbols = rd32(addr, 12);
            info.stringtable_fileoff = rd32(addr, 16);
            info.stringtable_size = rd32(addr, 20);
        }
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn lilu_mach_find_uuid(header: *const u8, header_size: usize) -> *const u8 {
    if header.is_null() {
        return core::ptr::null();
    }
    let end = header as usize + header_size;
    let mut found: *const u8 = core::ptr::null();
    // the walk reports a malformed command as false; a UUID found before it is returned, as before
    let _ = walk_commands(header, header_size, |addr, cmd, _| {
        if cmd == LC_UUID {
            if addr as usize + UUID_COMMAND > end {
                return false;
            }
            found = addr.add(8);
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
    if nlist_off > u64::MAX - size.max(1) || str_off > u64::MAX - size.max(1) {
        return false;
    }

    for i in 0..nr_symbols as u64 {
        // the C++ stops at the first symbol table entry that does not fit in the buffer
        let entry = match nlist_off.checked_add(i * NLIST_64 as u64) {
            Some(e) if e.checked_add(NLIST_64 as u64).map_or(false, |end| end <= size) => e,
            _ => return false,
        };
        let nlist = sym_buf.add(entry as usize);
        let n_strx = rd32(nlist, 0) as u64;
        let n_type = rd8(nlist, 4);
        if n_type & N_STAB != 0 {
            continue;
        }
        // an undefined symbol is only a reference to another binary and has no address here
        if n_type & N_TYPE == N_UNDF && rd64(nlist, 8) == 0 {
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
                *value = rd64(nlist, 8);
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

    let ncmds = rd32(ptr, NCMDS_OFFSET);
    let end = ptr as usize + source_size;
    let mut cmd = ptr.add(cmd_start);

    for _ in 0..ncmds {
        if !aligned4(cmd) {
            return;
        }
        let c = cmd as usize;
        if c + LOAD_COMMAND > end {
            return;
        }
        let cmdsize = rd32(cmd, 4);
        if c + cmdsize as usize > end {
            return;
        }

        let kind = rd32(cmd, 0);
        if kind == LC_SEGMENT {
            if c + SEGMENT_COMMAND > end {
                return;
            }
            if name16_eq(cmd.add(8), segment_name) {
                let nsects = rd32(cmd, 48) as u64;
                let sect0 = c + SEGMENT_COMMAND;
                if sect0 as u64 + SECTION as u64 * nsects > end as u64 {
                    return;
                }
                for s in 0..nsects as usize {
                    let sect = cmd.add(SEGMENT_COMMAND + s * SECTION);
                    if name16_eq(sect, section_name) {
                        let offset = rd32(sect, 40) as u64;
                        let size = rd32(sect, 36) as u64;
                        if offset + size > source_size as u64 {
                            return;
                        }
                        out.found = 1;
                        out.vmsegment = rd32(cmd, 24) as u64;
                        out.vmsection = rd32(sect, 32) as u64;
                        out.section_offset = offset;
                        out.section_size = size;
                        return;
                    }
                }
            }
        } else if kind == LC_SEGMENT_64 {
            if c + SEGMENT_COMMAND_64 > end {
                return;
            }
            if name16_eq(cmd.add(8), segment_name) {
                let nsects = rd32(cmd, 64) as u64;
                let sect0 = c + SEGMENT_COMMAND_64;
                if sect0 as u64 + SECTION_64 as u64 * nsects > end as u64 {
                    return;
                }
                for s in 0..nsects as usize {
                    let sect = cmd.add(SEGMENT_COMMAND_64 + s * SECTION_64);
                    if name16_eq(sect, section_name) {
                        let offset = rd32(sect, 48) as u64;
                        let size = rd64(sect, 40);
                        if offset.checked_add(size).map_or(true, |e| e > source_size as u64) {
                            return;
                        }
                        out.found = 1;
                        out.vmsegment = rd64(cmd, 24);
                        out.vmsection = rd64(sect, 32);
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
        cmd = cmd.add(cmdsize as usize);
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
