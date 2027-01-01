// Instruction lengths of hde64 and hde32. The kernel patcher moves whole instructions of a function to a trampoline,
// so a wrong length breaks the function. The expected lengths are those of objdump.
//
//   make -C Tests test-hde

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef _M_X64
#define _M_X64 1
#endif
#include "../hde/hde64.c"

unsigned int hde32_length(const void *code, int *error);

static unsigned int hde64_length(const void *code, int *error) {
    hde64s hs;
    unsigned int len = hde64_disasm(code, &hs);
    *error = (hs.flags & F_ERROR) != 0;
    return len;
}

struct Case {
    const char *text;
    unsigned int len;
    uint8_t code[15];
};

static const struct Case cases64[] = {
    {"push rbp", 1, {0x55}},
    {"mov rbp, rsp", 3, {0x48, 0x89, 0xe5}},
    {"sub rsp, 0x18", 4, {0x48, 0x83, 0xec, 0x18}},
    {"mov rax, [rip+disp32]", 7, {0x48, 0x8b, 0x05, 1, 2, 3, 4}},
    {"inc qword [rip+disp32]", 7, {0x48, 0xff, 0x05, 1, 2, 3, 4}},
    {"mov rax, imm64", 10, {0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8}},
    {"nopw 0(rax,rax)", 9, {0x66, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0}},
    {"endbr64", 4, {0xf3, 0x0f, 0x1e, 0xfa}},
    // two-byte opcodes that share the second byte with F6 and F7, but have no immediate
    {"psadbw mm1, mm4", 3, {0x0f, 0xf6, 0xcc}},
    {"psadbw xmm0, xmm6", 4, {0x66, 0x0f, 0xf6, 0xc6}},
    {"maskmovq mm0, mm0", 3, {0x0f, 0xf7, 0xc0}},
    {"test bl, imm8", 3, {0xf6, 0xc3, 1}},
    {"test ebx, imm32", 6, {0xf7, 0xc3, 1, 2, 3, 4}},
    // opcodes that take a ModRM byte
    {"popcnt rax, rdi", 5, {0xf3, 0x48, 0x0f, 0xb8, 0xc7}},
    {"vmread [rdi+disp32], rdi", 7, {0x0f, 0x78, 0xbf, 1, 2, 3, 4}},
    {"vmwrite rbx, [rdi+disp8]", 4, {0x0f, 0x79, 0x5f, 0x37}},
    {"extrq xmm2, xmm4", 4, {0x66, 0x0f, 0x79, 0xd4}},
    {"insertq xmm3, xmm1, 1, 2", 6, {0xf2, 0x0f, 0x78, 0xd9, 1, 2}},
    // F3 is a part of the opcode
    {"tzcnt eax, edi", 4, {0xf3, 0x0f, 0xbc, 0xc7}},
    {"lzcnt rax, rdi", 5, {0xf3, 0x48, 0x0f, 0xbd, 0xc7}},
    // REX.W takes precedence over the operand size prefix
    {"sbb rax, imm32", 7, {0x66, 0x4b, 0x1d, 1, 2, 3, 4}},
    {"sbb ax, imm16", 4, {0x66, 0x1d, 1, 2}},
    // the address size prefix selects 32-bit addressing, not 16-bit
    {"sub ch, [esi+disp32]", 7, {0x67, 0x2a, 0xae, 1, 2, 3, 4}},
    {"mov [eip+disp32], esp", 7, {0x67, 0x89, 0x25, 1, 2, 3, 4}},
    {"mov eax, [moffs32]", 6, {0x67, 0xa1, 1, 2, 3, 4}},
    {"mov eax, [moffs64]", 9, {0xa1, 1, 2, 3, 4, 5, 6, 7, 8}},
};

static const struct Case cases32[] = {
    {"push ebp", 1, {0x55}},
    {"mov ebp, esp", 2, {0x89, 0xe5}},
    {"mov eax, [bp+disp16]", 5, {0x67, 0x8b, 0x86, 1, 2}},
    {"mov eax, [moffs16]", 4, {0x67, 0xa1, 1, 2}},
    {"psadbw xmm0, xmm6", 4, {0x66, 0x0f, 0xf6, 0xc6}},
    {"maskmovq mm1, mm0", 3, {0x0f, 0xf7, 0xc8}},
    {"popcnt edx, [ebp+disp8]", 5, {0xf3, 0x0f, 0xb8, 0x55, 0xbc}},
    {"vmread [ebx+disp32], eax", 7, {0x0f, 0x78, 0x83, 1, 2, 3, 4}},
    {"insertq xmm3, xmm3, 1, 2", 6, {0xf2, 0x0f, 0x78, 0xdb, 1, 2}},
    {"tzcnt eax, edi", 4, {0xf3, 0x0f, 0xbc, 0xc7}},
};

static int check(const char *name, unsigned int (*length)(const void *, int *), const struct Case *cases, size_t num) {
    int failures = 0;
    for (size_t i = 0; i < num; i++) {
        // hde may read up to 32 bytes
        uint8_t code[64];
        int error = 0;
        memset(code, 0x90, sizeof(code));
        memcpy(code, cases[i].code, cases[i].len);
        unsigned int len = length(code, &error);
        if (len != cases[i].len || error) {
            fprintf(stderr, "FAIL %s: %s has length %u instead of %u, error %d\n", name, cases[i].text, len, cases[i].len, error);
            failures++;
        }
    }
    return failures;
}

int main(void) {
    size_t num64 = sizeof(cases64) / sizeof(cases64[0]), num32 = sizeof(cases32) / sizeof(cases32[0]);
    int failures = check("hde64", hde64_length, cases64, num64) + check("hde32", hde32_length, cases32, num32);
    printf("hde: %zu instructions, %d failures\n", num64 + num32, failures);
    return failures != 0;
}
