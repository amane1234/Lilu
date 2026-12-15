// Differential test of the Rust LZVN and LZSS decoders (LiluMachCoreRust, kern_compression_core.h) against the C
// they replaced (lzvn/lzvn.c and decompress_lzss() in CompressionReference.hpp), under ASan with buffers of exactly
// the size passed.
//
// LZVN: streams built from random instructions (valid ones and broken ones), then mutated or cut. Both sides must
// return the same length and bytes, except where lzvn.c copies a match that has no distance yet (a match-only
// instruction before any other match): its output from there on holds whatever was in the destination (left over
// from a wide copy, or the buffer's old contents), and the Rust side stops at the start of that instruction.
// noDistanceMatch() walks the instructions to find it.
// LZSS: random and compressible data round-tripped through compress_lzss(), and random or mutated streams; both
// sides must agree everywhere.
//
//   make -C Tests test-rust            (CASES=n changes the number of cases of each kind)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

extern "C" size_t lzvn_decode_buffer(void *dst, size_t dst_size, const void *src, size_t src_size);
#include "CompressionReference.hpp"
#include "../Lilu/Sources/kern_compression_core.h"

static uint64_t g_seed = 0x2545f4914f6cdd1dull;
static uint64_t rnd() {
    g_seed ^= g_seed << 13; g_seed ^= g_seed >> 7; g_seed ^= g_seed << 17;
    return g_seed * 0x9e3779b97f4a7c15ull;
}
static uint32_t below(uint32_t n) { return n ? (uint32_t)(rnd() % n) : 0; }
static bool chance(uint32_t pct) { return below(100) < pct; }

static long g_checks = 0, g_fail = 0, g_lzvn_nodist = 0, g_lzvn_full = 0, g_lzss_roundtrip = 0;
#define CHECK(cond, ...) do { g_checks++; if (!(cond)) { if (g_fail++ < 20) { fprintf(stderr, "FAIL %s:%d: %s  ", __FILE__, __LINE__, #cond); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } } while (0)

typedef std::vector<uint8_t> Bytes;

// a heap copy of exactly v.size() bytes (no pointer at all when empty, as a caller with nothing would pass)
struct Heap {
    uint8_t *p;
    size_t n;
    explicit Heap(const Bytes &v) : p(v.empty() ? nullptr : (uint8_t *)malloc(v.size())), n(v.size()) {
        if (p) memcpy(p, v.data(), n);
    }
    Heap(size_t size, uint8_t fill) : p(size ? (uint8_t *)malloc(size) : nullptr), n(size) {
        if (p) memset(p, fill, n);
    }
    ~Heap() { free(p); }
    Heap(const Heap &) = delete;
};

// ---------------------------------------------------------------- LZVN

static void lit(Bytes &s, size_t &out, size_t L) {
    if (L < 16) {
        s.push_back((uint8_t)(0xe0 | L));
    } else {
        s.push_back(0xe0);
        s.push_back((uint8_t)(L - 16));
    }
    for (size_t i = 0; i < L; i++) s.push_back((uint8_t)(chance(50) ? 'a' + below(4) : rnd()));
    out += L;
}

// a distance for a match, usually one that is valid
static size_t pickDist(size_t out, size_t max) {
    if (chance(8)) return below((uint32_t)max + 1);
    size_t lim = out < max ? out : max;
    return lim ? 1 + below((uint32_t)lim) : 0;
}

static Bytes makeLzvn() {
    Bytes s;
    size_t out = 0;
    bool haveDist = false;
    size_t ops = 1 + below(chance(20) ? 400 : 40);
    if (chance(90)) { lit(s, out, 1 + below(40)); }
    for (size_t k = 0; k < ops; k++) {
        size_t L = below(4), M, D;
        uint32_t kind = below(100);
        uint8_t litbytes[3] = {(uint8_t)rnd(), (uint8_t)rnd(), (uint8_t)rnd()};
        if (kind < 15) {
            lit(s, out, 1 + below(chance(20) ? 271 : 15));
            continue;
        } else if (kind < 40) {
            // sml_d LLMMMDDD DDDDDDDD: low 3 bits 0..5, and not an opcode of another kind
            uint8_t opc;
            do {
                M = 3 + below(8);
                D = pickDist(out + L, 1535);
                opc = (uint8_t)(L << 6 | (M - 3) << 3 | (D >> 8));
            } while ((opc & 7) >= 6 || (opc >= 0x70 && opc < 0x80) || opc >= 0xa0 && opc < 0xc0 || opc >= 0xd0);
            s.push_back(opc);
            s.push_back((uint8_t)D);
        } else if (kind < 55) {
            // med_d 101LLMMM DDDDDDMM DDDDDDDD
            L = below(4);
            M = 3 + below(32);
            D = pickDist(out + L, 16383);
            s.push_back((uint8_t)(0xa0 | L << 3 | (M - 3) >> 2));
            uint16_t w = (uint16_t)(D << 2 | ((M - 3) & 3));
            s.push_back((uint8_t)w);
            s.push_back((uint8_t)(w >> 8));
        } else if (kind < 65) {
            // lrg_d LLMMM111 DDDDDDDD DDDDDDDD
            uint8_t opc;
            do {
                M = 3 + below(8);
                opc = (uint8_t)(L << 6 | (M - 3) << 3 | 7);
            } while ((opc >= 0x70 && opc < 0x80) || opc >= 0xd0);
            D = pickDist(out + L, 65535);
            s.push_back(opc);
            s.push_back((uint8_t)D);
            s.push_back((uint8_t)(D >> 8));
        } else if (kind < 75) {
            // pre_d LLMMM110
            uint8_t opc;
            do {
                L = below(4);
                M = 3 + below(8);
                opc = (uint8_t)(L << 6 | (M - 3) << 3 | 6);
            } while (opc < 0x40 || (opc >= 0x70 && opc < 0x80) || opc >= 0xd0);
            s.push_back(opc);
            D = 1;
        } else if (kind < 90) {
            // sml_m 1111MMMM / lrg_m 11110000 MMMMMMMM: no literal, the previous distance
            if (!haveDist && chance(90)) { k--; continue; }
            if (chance(70)) {
                M = 1 + below(15);
                s.push_back((uint8_t)(0xf0 | M));
            } else {
                M = 16 + below(256);
                s.push_back(0xf0);
                s.push_back((uint8_t)(M - 16));
            }
            out += M;
            continue;
        } else if (kind < 95) {
            s.push_back(chance(50) ? 0x0e : 0x16);
            continue;
        } else {
            // undefined
            static const uint8_t u[] = {0x1e, 0x26, 0x2e, 0x36, 0x3e, 0x70, 0x7f, 0xd0, 0xdf};
            s.push_back(u[below(sizeof(u))]);
            continue;
        }
        for (size_t i = 0; i < L; i++) s.push_back(litbytes[i]);
        out += L + M;
        haveDist = true;
    }
    if (chance(90)) { s.push_back(6); for (int i = 0; i < 7; i++) s.push_back(0); }
    return s;
}

static void mutate(Bytes &s) {
    if (s.empty()) return;
    if (chance(30)) s.resize(below((uint32_t)s.size() + 1));
    if (chance(30)) {
        int n = 1 + (int)below(4);
        while (n-- && !s.empty()) s[below((uint32_t)s.size())] = (uint8_t)rnd();
    }
}

// The output position of the first match-only instruction that lzvn.c runs with distance 0, or -1 when it stops
// before one. Only instruction lengths and output lengths, no bytes; the stop conditions are those of lzvn.c.
static long noDistanceMatch(const Bytes &src, size_t cap) {
    size_t s = 0, d = 0, dist = 0, n = src.size();
    if (n == 0 || cap == 0) return -1;
    for (;;) {
        size_t left = n - s, L = 0, M = 0, ol;
        uint8_t opc = src[s];
        if (opc >= 0xe0 && opc <= 0xef) {           // literal
            if (opc == 0xe0) { if (left <= 2) return -1; L = src[s + 1] + 16; ol = 2; } else { L = opc & 15; ol = 1; }
            if (left <= ol + L || d + L > cap) return -1;
            s += ol + L; d += L;
            continue;
        }
        if (opc >= 0xf0) {                          // match only
            if (opc == 0xf0) { if (left <= 2) return -1; M = src[s + 1] + 16; ol = 2; } else { if (left <= 1) return -1; M = opc & 15; ol = 1; }
            if (dist == 0) return (long)d;
            s += ol; d += M;
            if (d > cap) return -1;
            continue;
        }
        if (opc == 0x0e || opc == 0x16) { if (left <= 1) return -1; s++; continue; }
        if (opc == 0x06 || opc == 0x1e || opc == 0x26 || opc == 0x2e || opc == 0x36 || opc == 0x3e ||
            (opc >= 0x70 && opc <= 0x7f) || (opc >= 0xd0 && opc <= 0xdf)) return -1;
        size_t nd = dist;
        if (opc >= 0xa0 && opc <= 0xbf) {           // med_d
            ol = 3; L = (opc >> 3) & 3;
            if (left <= ol + L) return -1;
            unsigned w = src[s + 1] | src[s + 2] << 8;
            M = (((opc & 7u) << 2) | (w & 3)) + 3; nd = w >> 2;
        } else {
            L = opc >> 6; M = ((opc >> 3) & 7) + 3;
            if ((opc & 7) == 7) { ol = 3; if (left <= ol + L) return -1; nd = src[s + 1] | src[s + 2] << 8; }
            else if ((opc & 7) == 6) { ol = 1; if (left <= ol + L) return -1; }
            else { ol = 2; if (left <= ol + L) return -1; nd = (opc & 7u) << 8 | src[s + 1]; }
        }
        dist = nd;
        s += ol + L; d += L;
        if (d > cap || dist > d || dist == 0) return -1;
        d += M;
        if (d > cap) return -1;
    }
}

static void checkLzvn(const Bytes &src, size_t cap) {
    Heap in(src);
    Heap c(cap, 0x00), r(cap, 0x5a);
    size_t nc = lzvn_decode_buffer(c.p, cap, in.p, in.n);
    size_t nr = lilu_lzvn_decode(r.p, cap, in.p, in.n);
    CHECK(nr <= cap, "nr %zu cap %zu", nr, cap);
    long nodist = noDistanceMatch(src, cap);
    if (nodist < 0) {
        CHECK(nr == nc, "lzvn length rust %zu c %zu (src %zu, cap %zu)", nr, nc, src.size(), cap);
        if (nc == cap && cap) g_lzvn_full++;
    } else {
        // lzvn.c copied a match with no distance; the Rust side stops at its start
        g_lzvn_nodist++;
        CHECK(nr == (size_t)nodist && nr <= nc, "lzvn (no distance at %ld) rust %zu c %zu", nodist, nr, nc);
    }
    if (nr <= nc && nr) CHECK(memcmp(r.p, c.p, nr) == 0, "lzvn bytes differ (len %zu)", nr);
}

// ---------------------------------------------------------------- LZSS

static void checkLzss(const Bytes &src, size_t cap) {
    Heap in(src);
    Heap c(cap, 0x00), r(cap, 0x5a);
    size_t nc = in.n && cap ? decompress_lzss(c.p, (uint32_t)cap, in.p, (uint32_t)in.n) : 0;
    size_t nr = lilu_lzss_decode(r.p, cap, in.p, in.n);
    CHECK(nr == nc, "lzss length rust %zu c %zu (src %zu, cap %zu)", nr, nc, src.size(), cap);
    if (nr == nc && nr) CHECK(memcmp(r.p, c.p, nr) == 0, "lzss bytes differ (len %zu)", nr);
}

static Bytes makeData(size_t n) {
    Bytes v;
    while (v.size() < n) {
        if (!v.empty() && chance(50)) {
            size_t from = below((uint32_t)v.size()), len = 1 + below(40);
            for (size_t i = 0; i < len && v.size() < n; i++) v.push_back(v[from + i]);
        } else {
            v.push_back(chance(50) ? (uint8_t)rnd() : (uint8_t)(' ' + below(4)));
        }
    }
    return v;
}

static void roundTripLzss(size_t n) {
    Bytes data = makeData(n);
    Heap in(data);
    size_t cap = n + n / 8 + 64;
    Heap packed(cap, 0);
    uint8_t *end = compress_lzss(packed.p, (uint32_t)cap, in.p, (uint32_t)n);
    CHECK(end != nullptr, "compress_lzss failed for %zu bytes", n);
    if (!end) return;
    Bytes stream(packed.p, end);
    Heap out(n, 0x5a);
    size_t nr = lilu_lzss_decode(out.p, n, stream.data(), stream.size());
    CHECK(nr == n && memcmp(out.p, data.data(), n) == 0, "lzss round trip of %zu bytes gave %zu", n, nr);
    g_lzss_roundtrip++;
    checkLzss(stream, n);
    checkLzss(stream, below((uint32_t)n + 1));
    mutate(stream);
    checkLzss(stream, n + below(64));
}

int main() {
    long cases = getenv("CASES") ? atol(getenv("CASES")) : 200000;

    for (long i = 0; i < cases; i++) {
        Bytes s = makeLzvn();
        if (chance(40)) mutate(s);
        size_t cap = chance(70) ? 1 + below(4096) : below(64);
        checkLzvn(s, cap);
    }
    for (long i = 0; i < cases / 4; i++) {
        Bytes s(below(64));
        for (auto &b : s) b = (uint8_t)rnd();
        checkLzvn(s, below(256));
    }

    for (long i = 0; i < cases / 20; i++) roundTripLzss(chance(10) ? 1 + below(70000) : 1 + below(3000));
    for (long i = 0; i < cases / 4; i++) {
        Bytes s(below(300));
        for (auto &b : s) b = (uint8_t)rnd();
        checkLzss(s, below(600));
    }

    printf("compression: %ld checks, %ld failures (lzvn: %ld filled the destination, %ld no-distance matches;"
           " lzss: %ld round trips)\n", g_checks, g_fail, g_lzvn_full, g_lzvn_nodist, g_lzss_roundtrip);
    return g_fail ? 1 : 0;
}
