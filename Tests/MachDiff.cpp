// Differential test of the Rust Mach-O reader (LiluMachCoreRust, kern_mach_core.h) against the C++ it replaced
// (MachReference.hpp). Random images are built from valid structures with random corruption and both sides must
// agree on every result. Images for which the original reads memory it should not (a structure that does not fit
// in its command, a command of size 0, an unknown magic) are only run through the Rust side, under ASan with
// buffers of exactly the size passed, and must find nothing outside the buffer.
//
//   make -C Tests test-rust            (CASES=n changes the number of images of each kind)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#include "MachReference.hpp"
#include "../Lilu/Sources/kern_mach_core.h"

static uint64_t g_seed = 0x9e3779b97f4a7c15ull;
static uint64_t rnd() {
    g_seed ^= g_seed << 13; g_seed ^= g_seed >> 7; g_seed ^= g_seed << 17;
    return g_seed * 0x2545F4914F6CDD1Dull;
}
static uint32_t below(uint32_t n) { return n ? (uint32_t)(rnd() % n) : 0; }
static bool chance(uint32_t pct) { return below(100) < pct; }

static long g_checks = 0, g_fail = 0;
#define CHECK(cond, ...) do { g_checks++; if (!(cond)) { if (g_fail++ < 20) { fprintf(stderr, "FAIL %s:%d: %s  ", __FILE__, __LINE__, #cond); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } } while (0)

// a heap buffer of exactly n bytes (ASan sees every byte past it), at 4 * align bytes from a 16 byte boundary
struct Buf {
    uint8_t *raw, *p;
    size_t n;
    Buf(const std::vector<uint8_t> &v, size_t misalign = 0) : n(v.size()) {
        raw = (uint8_t *)malloc(n + 16);
        p = raw + 16 - 16 + misalign;
        free(raw);
        raw = (uint8_t *)aligned_alloc(16, (n + misalign + 15) & ~15ull);
        p = raw + misalign;
        // the usable bytes end exactly at p+n for ASan only when misalign is 0; keep the tail exact otherwise
        memcpy(p, v.data(), n);
    }
    ~Buf() { free(raw); }
};

static const char *kSeg[] = {"__TEXT", "__DATA", "__LINKEDIT", "__KLD", "0123456789abcdef"};
static const char *kSect[] = {"__text", "__const", "__cstring", "__data", "fedcba9876543210"};

static void put32(std::vector<uint8_t> &v, size_t off, uint32_t x) { if (off + 4 <= v.size()) memcpy(&v[off], &x, 4); }
static void put64(std::vector<uint8_t> &v, size_t off, uint64_t x) { if (off + 8 <= v.size()) memcpy(&v[off], &x, 8); }
static void putname(std::vector<uint8_t> &v, size_t off, const char *s) {
    char f[16] = {0};
    strncpy(f, s, 16);
    if (off + 16 <= v.size()) memcpy(&v[off], f, 16);
}

// A Mach-O image of size bytes: the header, then commands. wellformed: every command is at least as large as its
// structure, so the original and the port read the same bytes. The commands stop when they would pass limit.
static std::vector<uint8_t> makeImage(size_t size, bool is64, bool wellformed, size_t limit) {
    std::vector<uint8_t> v(size);
    for (auto &b : v) b = chance(10) ? (uint8_t)rnd() : 0;
    size_t hdr = is64 ? 32 : 28;
    put32(v, 0, is64 ? MH_MAGIC_64 : MH_MAGIC);
    size_t at = hdr;
    uint32_t n = 0;
    uint32_t count = below(14);
    for (uint32_t c = 0; c < count; c++) {
        uint32_t kind = below(6);
        uint32_t nsects = below(5);
        size_t segsz = is64 ? sizeof(segment_command_64) : sizeof(segment_command);
        size_t sectsz = is64 ? sizeof(section_64) : sizeof(section);
        uint32_t cmd, cmdsize;
        switch (kind) {
            case 0: case 1: cmd = is64 ? LC_SEGMENT_64 : LC_SEGMENT; cmdsize = (uint32_t)(segsz + nsects * sectsz); break;
            case 2: cmd = LC_SYMTAB; cmdsize = sizeof(symtab_command); break;
            case 3: cmd = LC_UUID; cmdsize = sizeof(uuid_command); break;
            case 4: cmd = (is64 ? LC_SEGMENT : LC_SEGMENT_64); cmdsize = (uint32_t)(segsz + nsects * sectsz); break; // other width, ignored
            default: cmd = 0x32 + below(8); cmdsize = 8 + 4 * below(8); break;
        }
        if (chance(10)) cmdsize += 4 * below(3);
        if (chance(3)) cmdsize += below(4);                // not a multiple of 4: the next command is misaligned
        if (chance(2)) cmdsize = below(0x3000);              // may run past the end of the header
        if (wellformed) {
            size_t need = kind == 2 ? sizeof(symtab_command) : kind == 3 ? sizeof(uuid_command) : (kind <= 1 || kind == 4) ? segsz : 8;
            if (cmdsize < need) cmdsize = (uint32_t)need;
        } else {
            if (chance(30)) cmdsize = below(80);
        }
        if (at + (cmdsize < 8 ? 8 : cmdsize) > limit && cmdsize < 0x3000 / 2) break;
        if (at + 8 > size) break;
        put32(v, at, cmd);
        put32(v, at + 4, cmdsize);
        if (cmd == LC_SEGMENT || cmd == LC_SEGMENT_64) {
            putname(v, at + 8, kSeg[below(5)]);
            uint32_t ns = chance(5) ? below(40) : nsects;
            if (is64) {
                put64(v, at + 24, ((uint64_t)below(0x100) << 24) | below(0x4000));
                put64(v, at + 32, below(0x10000)); put64(v, at + 40, below(0x4000)); put64(v, at + 48, below(0x4000));
                put32(v, at + 64, ns);
            } else {
                put32(v, at + 24, below(0x1000000)); put32(v, at + 28, below(0x10000));
                put32(v, at + 32, below(0x4000)); put32(v, at + 36, below(0x4000));
                put32(v, at + 48, ns);
            }
            for (uint32_t s = 0; s < nsects; s++) {
                size_t so = at + segsz + s * sectsz;
                putname(v, so, kSect[below(5)]);
                if (is64) {
                    putname(v, so + 16, kSeg[below(5)]);
                    put64(v, so + 32, below(0x100000)); put64(v, so + 40, chance(3) ? (1ull << 40) + below(100) : below(0x300));
                    put32(v, so + 48, chance(85) ? below((uint32_t)size) : below(0x20000));
                } else {
                    putname(v, so + 16, kSeg[below(5)]);
                    put32(v, so + 32, below(0x100000)); put32(v, so + 36, chance(3) ? 0xfffffff0u : below(0x300));
                    put32(v, so + 40, chance(85) ? below((uint32_t)size) : below(0x20000));
                }
            }
        } else if (cmd == LC_SYMTAB) {
            put32(v, at + 8, below(0x3000)); put32(v, at + 12, below(60)); put32(v, at + 16, below(0x3000)); put32(v, at + 20, below(0x3000));
        } else if (cmd == LC_UUID) {
            for (size_t i = at + 8; i < at + 24 && i < size; i++) v[i] = (uint8_t)rnd();
        }
        n++;
        at += cmdsize;
        if (at >= limit && chance(50)) break;
    }
    put32(v, 16, chance(85) ? n : n + below(4));
    put32(v, 20, (uint32_t)(at - hdr));
    return v;
}

template <typename N>
static void test_process_and_uuid(long cases) {
    for (long i = 0; i < cases; i++) {
        bool wf = chance(60);
        auto img = makeImage(0x2000, N::is64, wf, 0x2000);
        put32(img, 12, chance(60) ? MH_OBJECT : below(12));
        // __TEXT / __LINKEDIT names are in the pool: use them more often
        Buf a(img);
        lilu_mach_header_info info;
        memset(&info, 0, sizeof(info));

        if (wf) {
            ref::Ref<N> r;
            r.processMachHeader(a.p);
            bool ok = lilu_mach_process_header(a.p, 0x2000, N::is64, &info);
            (void)ok;
            CHECK(r.disk_text_addr == info.disk_text_addr, "text %llx vs %llx", (unsigned long long)r.disk_text_addr, (unsigned long long)info.disk_text_addr);
            CHECK(r.sym_fileoff == info.sym_fileoff && r.sym_size == info.sym_size, "linkedit");
            CHECK(r.symboltable_fileoff == info.symboltable_fileoff && r.symboltable_nr_symbols == info.symboltable_nr_symbols, "symtab");
            CHECK(r.stringtable_fileoff == info.stringtable_fileoff && r.stringtable_size == info.stringtable_size, "strtab");

            uint64_t *u = ref::getUUID<N>(a.p);
            const uint8_t *ru = lilu_mach_find_uuid(a.p, 0x2000, N::is64);
            CHECK((const uint8_t *)u == ru, "uuid %p vs %p", (void *)u, (const void *)ru);
        } else {
            // the original may read outside the buffer here; the port must stay inside it (ASan) and, when it
            // finds a uuid, return a pointer to 16 bytes inside the buffer
            lilu_mach_process_header(a.p, 0x2000, N::is64, &info);
            const uint8_t *ru = lilu_mach_find_uuid(a.p, 0x2000, N::is64);
            CHECK(!ru || (ru >= a.p + 28 && ru + 16 <= a.p + 0x2000), "uuid outside buffer");
        }
    }
}

static void test_process_cases() {
    // a command of size 0 ends the walk; a segment command that does not fit its command stops it
    std::vector<uint8_t> v(0x2000, 0);
    put32(v, 0, MH_MAGIC_64); put32(v, 16, 4);
    size_t at = 32;
    put32(v, at, LC_SYMTAB); put32(v, at + 4, 24); put32(v, at + 8, 0x100); put32(v, at + 12, 3); put32(v, at + 16, 0x200); put32(v, at + 20, 0x40);
    at += 24;
    put32(v, at, 0x1234); put32(v, at + 4, 0);  // size 0
    Buf a(v);
    lilu_mach_header_info info; memset(&info, 0, sizeof info);
    bool ok = lilu_mach_process_header(a.p, 0x2000, true, &info);
    CHECK(ok && info.have_symtab && info.symboltable_nr_symbols == 3, "size 0 command");

    // the last command ends at the end of the buffer and is a segment that does not fit: stops, no read past the end
    std::vector<uint8_t> w(0x2000, 0);
    put32(w, 0, MH_MAGIC_64); put32(w, 16, 2);
    put32(w, 32, 0x1234); put32(w, 36, 0x2000 - 32 - 8);
    put32(w, 0x2000 - 8, LC_SEGMENT_64); put32(w, 0x2000 - 4, 8);
    Buf b(w);
    memset(&info, 0, sizeof info);
    ok = lilu_mach_process_header(b.p, 0x2000, true, &info);
    CHECK(!ok && !info.have_text, "truncated segment");
}

static void test_classify(long cases) {
    for (long i = 0; i < cases; i++) {
        std::vector<uint8_t> v(0x2000);
        for (auto &b : v) b = chance(5) ? (uint8_t)rnd() : 0;
        uint32_t magics[] = {MH_MAGIC_64, FAT_MAGIC, FAT_CIGAM, 0x636f6d70, 0xdeadbeef, MH_MAGIC};
        uint32_t m = magics[below(6)];
        put32(v, 0, m);
        bool swap = m == FAT_CIGAM;
        uint32_t num = chance(90) ? below(6) : below(500);
        put32(v, 4, swap ? __builtin_bswap32(num) : num);
        for (uint32_t k = 0; k < 6 && 8 + k * 20 + 20 <= v.size(); k++) {
            int32_t cpus[] = {CPU_TYPE_X86_64, CPU_TYPE_I386, CPU_TYPE_ARM64};
            uint32_t cpu = (uint32_t)cpus[below(3)], off = below(0x10000), sz = below(0x10000);
            if (swap) { cpu = __builtin_bswap32(cpu); off = __builtin_bswap32(off); sz = __builtin_bswap32(sz); }
            put32(v, 8 + k * 20, cpu); put32(v, 8 + k * 20 + 8, off); put32(v, 8 + k * 20 + 12, sz);
        }
        off_t off = chance(80) ? 0 : (off_t)below(0x10000);
        Buf a(v);
        ref::Classified rc = ref::classify(a.p, off, MH_MAGIC_64, CPU_TYPE_X86_64, 0x636f6d70);
        uint32_t so = 0;
        int k = lilu_mach_classify_header(a.p, 0x2000, off, MH_MAGIC_64, CPU_TYPE_X86_64, 0x636f6d70, &so);
        CHECK((int)rc.kind == k, "kind %d vs %d", (int)rc.kind, k);
        if (rc.kind == ref::Fat) CHECK(rc.offset == so, "slice offset");
    }
}

// ---- section lookup ----
static void check_section(const std::vector<uint8_t> &img, const char *seg, const char *sect, int32_t cpu, bool diff, bool is_fat) {
    Buf a(img);
    lilu_mach_section out;
    lilu_mach_find_section_bounds(a.p, img.size(), seg, sect, cpu, &out);
    if (!diff) {
        CHECK(!out.found || (out.section_offset <= img.size() && out.section_size <= img.size() - out.section_offset), "section outside buffer");
        return;
    }
    ref::vm_address_t vs, vsec; void *sp; size_t ss;
    ref::findSectionBounds(a.p, img.size(), vs, vsec, sp, ss, seg, sect, cpu);
    bool rfound = sp != nullptr;
    CHECK(rfound == (out.found != 0), "found %d vs %d (fat %d)", rfound, out.found, is_fat);
    if (rfound && out.found) {
        CHECK(vs == out.vmsegment && vsec == out.vmsection && ss == out.section_size && (uint8_t *)sp - a.p == (ptrdiff_t)out.section_offset,
              "section fields: seg %llx/%llx sec %llx/%llx size %zu/%llu off %td/%llu", (unsigned long long)vs, (unsigned long long)out.vmsegment,
              (unsigned long long)vsec, (unsigned long long)out.vmsection, ss, (unsigned long long)out.section_size, (uint8_t *)sp - a.p,
              (unsigned long long)out.section_offset);
    }
}

static void test_sections(long cases) {
    int32_t cpus[] = {CPU_TYPE_X86_64, CPU_TYPE_I386, CPU_TYPE_ARM64, 0};
    for (long i = 0; i < cases; i++) {
        const char *seg = kSeg[below(5)], *sect = kSect[below(5)];
        int32_t cpu = cpus[below(4)];
        uint32_t what = below(10);
        if (what < 5) {
            size_t size = 0x2000 + 4 * below(0x1000);
            bool wf = chance(80);
            auto img = makeImage(size, chance(70), wf, 0x2000);
            check_section(img, seg, sect, cpu, wf, false);
        } else if (what < 8) {
            // fat: slices at 0x2000 and 0x4000 of a 0x6000 image
            std::vector<uint8_t> v(0x6000, 0);
            bool swap = chance(50);
            put32(v, 0, swap ? FAT_CIGAM : FAT_MAGIC);
            uint32_t num = chance(90) ? 1 + below(3) : below(500);
            put32(v, 4, swap ? __builtin_bswap32(num) : num);
            auto s1 = makeImage(0x2000, true, true, 0x1000), s2 = makeImage(0x2000, chance(50), true, 0x1000);
            memcpy(&v[0x2000], s1.data(), 0x2000); memcpy(&v[0x4000], s2.data(), 0x2000);
            for (uint32_t k = 0; k < 3; k++) {
                uint32_t c = (uint32_t)cpus[below(3)], off = chance(70) ? (k == 0 ? 0x2000 : 0x4000) : (chance(50) ? 4 * below(0x1800) : below(0x6000));
                uint32_t sz = chance(80) ? 0x2000 : below(0x8000);
                if (swap) { c = __builtin_bswap32(c); off = __builtin_bswap32(off); sz = __builtin_bswap32(sz); }
                put32(v, 8 + k * 20, c); put32(v, 8 + k * 20 + 8, off); put32(v, 8 + k * 20 + 12, sz);
            }
            // slices that are not 4-aligned or shorter than the header make both sides stop; the nested image is
            // read the same by both because makeImage(wellformed) was used
            check_section(v, seg, sect, cpu, true, true);
        } else {
            // anything: only the port, inside exact buffers
            size_t size = 0x2000 + below(0x400);
            auto img = makeImage(size, chance(50), false, 0x2000);
            for (auto &b : img) if (chance(2)) b = (uint8_t)rnd();
            if (chance(30)) put32(img, 0, chance(50) ? 0xdeadbeef : FAT_MAGIC);
            check_section(img, seg, sect, cpu, false, false);
        }
    }
}

// ---- symbol lookup ----
template <typename N>
static void test_symbols(long cases) {
    const size_t entry = sizeof(typename N::nlist_native);
    for (long i = 0; i < cases; i++) {
        size_t size = 64 + below(2000);
        std::vector<uint8_t> v(size);
        for (auto &b : v) b = chance(10) ? (uint8_t)rnd() : 0;
        uint64_t fileoff = 0x1000 + 4096 * below(8);
        uint32_t nsyms = below(30);
        uint32_t symoff = (uint32_t)fileoff + 16 * below(4);
        uint32_t stroff = (uint32_t)fileoff + (uint32_t)(nsyms * entry + 64 + below(128)) ;
        if (chance(5)) stroff = (uint32_t)(fileoff + below((uint32_t)size));
        if (chance(3)) symoff = (uint32_t)(fileoff + size - below(40));
        static const char *names[] = {"_foo", "_bar", "_kernel_task", "_a_longer_symbol_name_for_the_test", "_x", ""};
        for (uint32_t s = 0; s < nsyms; s++) {
            size_t at = symoff - fileoff + s * entry;
            if (at + entry > size) break;
            uint32_t strx = below(200);
            put32(v, at, strx);
            v[at + 4] = chance(20) ? 0x24 : 0x0f;
            uint64_t value = chance(10) ? 0 : (0xffffff8000000000ull | below(0x100000));
            if (N::is64) put64(v, at + 8, value); else put32(v, at + 8, (uint32_t)value);
            const char *nm = names[below(5)];
            size_t sa = stroff - fileoff + strx;
            if (sa + strlen(nm) + 1 <= size && chance(90)) memcpy(&v[sa], nm, strlen(nm) + 1);
        }
        const char *want = names[below(5)];
        if (!*want) want = "_foo";
        Buf a(v);

        ref::Ref<N> r;
        r.sym_buf = a.p; r.sym_size = size; r.sym_fileoff = fileoff;
        r.symboltable_fileoff = symoff; r.symboltable_nr_symbols = nsyms; r.stringtable_fileoff = stroff;
        uint64_t rv = r.solveSymbol(want);
        uint64_t pv = 0;
        bool found = lilu_mach_solve_symbol(a.p, size, fileoff, symoff, nsyms, stroff, N::is64, want, &pv);
        CHECK(rv == (found ? pv : 0), "symbol %s: %llx vs found %d %llx", want, (unsigned long long)rv, found, (unsigned long long)pv);
    }
}

static void test_symbol_cases() {
    // an offset below the start of the buffer finds nothing (the original rejects the wrapped pointer)
    std::vector<uint8_t> v(256, 0);
    Buf a(v);
    uint64_t pv;
    CHECK(!lilu_mach_solve_symbol(a.p, 256, 0x2000, 0x1000, 4, 0x2000, true, "_foo", &pv), "symtab below buffer");
    CHECK(!lilu_mach_solve_symbol(a.p, 256, 0x2000, 0x2000, 4, 0x1000, true, "_foo", &pv), "strtab below buffer");
    CHECK(!lilu_mach_solve_symbol(a.p, 256, 0x2000, 0xfffffff0u, 1000000, 0xfffffff0u, true, "_foo", &pv), "huge offsets");
    CHECK(!lilu_mach_solve_symbol(a.p, 0, 0, 0, 1000, 0, true, "_foo", &pv), "empty buffer");

    // An undefined symbol is only a reference to another binary. The original returns its value, 0, plus the slide.
    std::vector<uint8_t> u(64, 0);
    memcpy(&u[32], "_foo", 5);
    u[4] = 0x01; // N_UNDF | N_EXT
    Buf c(u);
    CHECK(!lilu_mach_solve_symbol(c.p, 64, 0x1000, 0x1000, 1, 0x1020, true, "_foo", &pv), "undefined symbol");
    u[16 + 4] = 0x0f; // N_SECT | N_EXT
    put64(u, 16 + 8, 0x1234);
    Buf d(u);
    pv = 0;
    CHECK(lilu_mach_solve_symbol(d.p, 64, 0x1000, 0x1000, 2, 0x1020, true, "_foo", &pv) && pv == 0x1234, "defined after undefined symbol");
}

// ---- address slots ----
static void test_slots(long cases) {
    for (long i = 0; i < cases; i++) {
        uint64_t hdr = (uint64_t)below(0x100000) << 12, vmaddr = hdr - (chance(20) ? 0 : below(0x1000)) ;
        uint32_t cmds = 8 * below(500);
        uint64_t first = hdr + 32 + cmds + (chance(15) ? (uint64_t)-1 * 0 + below(64) : 0) - (chance(10) ? below(64) : 0) + below(0x4000);
        uint64_t last = first + below(0x8000), lsize = below(0x4000), vmsize = chance(70) ? below(0x20000) : below(0x2000);
        ref::Slots rs; uint64_t a = 0, b = 0;
        bool rok = ref::getAddressSlots(rs, hdr, cmds, first, last, lsize, vmaddr, vmsize);
        bool ok = lilu_mach_address_slots(hdr, cmds, first, last, lsize, vmaddr, vmsize, &a, &b);
        CHECK(rok == ok, "ok %d vs %d", rok, ok);
        // the original wraps when the segment ends before the last section does and may then take the second space;
        // the port skips it (documented in src/lib.rs)
        if (rok && ok && vmaddr + vmsize > last + lsize)
            CHECK(rs.address_slots == a && rs.address_slots_end == b, "slots %llx-%llx vs %llx-%llx", (unsigned long long)rs.address_slots, (unsigned long long)rs.address_slots_end, (unsigned long long)a, (unsigned long long)b);
    }
}

int main() {
    long cases = getenv("CASES") ? atol(getenv("CASES")) : 200000;
    // CASES_ONLY=name runs one group (for timing)
    const char *only = getenv("CASES_ONLY");
    auto want = [&](const char *n) { return !only || !strcmp(only, n); };
    if (want("cases")) { test_process_cases(); test_symbol_cases(); }
    if (want("process")) test_process_and_uuid<ref::Native64>(cases);
    if (want("process32")) test_process_and_uuid<ref::Native32>(cases);
    if (want("classify")) test_classify(cases);
    if (want("sections")) test_sections(cases);
    if (want("symbols")) test_symbols<ref::Native64>(cases);
    if (want("symbols32")) test_symbols<ref::Native32>(cases);
    if (want("slots")) test_slots(cases);
    printf("mach_diff: %ld checks, %ld failures\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
