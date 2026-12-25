// Moving the first instructions of a function to a trampoline (Lilu/Sources/kern_relocate.hpp), as done by
// KernelPatcher::createTrampoline for routed functions. The results are compared with the expected code, and
// 64-bit functions are also routed and executed.
//
//   make -C Tests test-relocate

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include <vector>

#ifdef RELOCATE_TEST_32
#include "../hde/hde32.h"
using hde_t = hde32s;
static constexpr auto hde_disasm = hde32_disasm;
static constexpr bool Is64 = false;
#else
#include "../hde/hde64.h"
using hde_t = hde64s;
static constexpr auto hde_disasm = hde64_disasm;
static constexpr bool Is64 = true;
#endif
#include "../Lilu/Sources/kern_relocate.hpp"

using Code = std::vector<uint8_t>;

static int failures = 0, checks = 0;

static void print(const char *name, const uint8_t *code, size_t size) {
	fprintf(stderr, "  %s:", name);
	for (size_t i = 0; i < size; i++) fprintf(stderr, " %02x", code[i]);
	fprintf(stderr, "\n");
}

// An empty result is for code that cannot be moved
static void expect(const char *name, Code code, const Code &result, uint64_t src = 0x10000, uint64_t dst = 0x20000, size_t dstSize = 64) {
	checks++;
	size_t size = code.size();
	code.resize(size + 32, 0x90); // hde may read up to 32 bytes
	Code out(dstSize + 16, 0xCC);
	size_t moved = Relocation::moveInstructions<Is64>(out.data(), dstSize, dst, code.data(), src, size, hde_disasm);
	bool good = moved == result.size() && (!moved || !memcmp(out.data(), result.data(), moved));
	for (size_t i = moved ? moved : dstSize; i < out.size(); i++)
		good &= out[i] == 0xCC;
	if (!good) {
		failures++;
		fprintf(stderr, "FAIL %s\n", name);
		print("expected", result.data(), result.size());
		print("obtained", out.data(), moved);
	}
}

static void testCommon() {
	expect("push, mov", {0x55, 0x89, 0xe5}, {0x55, 0x89, 0xe5});
	expect("je rel8", {0x74, 0x65}, {0x0f, 0x84, 0x61, 0x00, 0xff, 0xff});
	expect("je rel8 back", {0x74, 0xf0}, {0x0f, 0x84, 0xec, 0xff, 0xfe, 0xff});
	expect("jg rel8", {0x7f, 0x10}, {0x0f, 0x8f, 0x0c, 0x00, 0xff, 0xff});
	expect("jne,pn rel8", {0x2e, 0x75, 0x10}, {0x0f, 0x85, 0x0d, 0x00, 0xff, 0xff});
	expect("jmp rel8", {0xeb, 0x10}, {0xe9, 0x0d, 0x00, 0xff, 0xff});
	expect("jecxz rel8", {0xe3, 0x10}, {0xe3, 0x02, 0xeb, 0x05, 0xe9, 0x09, 0x00, 0xff, 0xff});
	expect("je rel32", {0x0f, 0x84, 0x35, 0x01, 0, 0}, {0x0f, 0x84, 0x35, 0x01, 0xff, 0xff});
	expect("call rel32", {0xe8, 0x35, 0x01, 0, 0}, {0xe8, 0x35, 0x01, 0xff, 0xff});
	expect("call next", {0xe8, 0, 0, 0, 0, 0x58}, {});
	// Jumps within the moved code
	expect("je to the end", {0x74, 0x01, 0x90}, {0x74, 0x01, 0x90});
	expect("je to the start", {0x90, 0x74, 0xfd}, {0x90, 0x74, 0xfd});
	expect("je over a longer one", {0x74, 0x02, 0x75, 0x40, 0x90}, {0x74, 0x06, 0x0f, 0x85, 0x3c, 0x00, 0xff, 0xff, 0x90});
	expect("je back over a longer one", {0x90, 0x75, 0x40, 0x74, 0xfb}, {0x90, 0x0f, 0x85, 0x3c, 0x00, 0xff, 0xff, 0x74, 0xf7});
	expect("jmp rel32 over a longer one", {0xe9, 0x02, 0, 0, 0, 0x75, 0x40}, {0xe9, 0x06, 0, 0, 0, 0x0f, 0x85, 0x3c, 0x00, 0xff, 0xff});
	expect("je into an instruction", {0x74, 0x01, 0x89, 0xe5}, {});
	// Not enough space
	expect("no space", {0x74, 0x65}, {}, 0x10000, 0x20000, 5);
	expect("just enough space", {0x74, 0x65}, {0x0f, 0x84, 0x61, 0x00, 0xff, 0xff}, 0x10000, 0x20000, 6);
}

#ifdef RELOCATE_TEST_32

int main() {
	testCommon();
	expect("absolute address", {0x8b, 0x05, 1, 2, 3, 4}, {0x8b, 0x05, 1, 2, 3, 4});
	expect("addresses wrap around", {0x74, 0x10}, {0x0f, 0x84, 0x0c, 0, 0, 0xc0}, 0xd0000000, 0x10000000);
	printf("relocate32: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}

#else

static uint8_t *memory;
static constexpr size_t OrgOff {0}, TrampolineOff {0x10000};

static size_t prologueSize(const uint8_t *code, size_t min) {
	size_t size = 0;
	while (size < min) {
		hde_t hs;
		size += hde_disasm(code + size, &hs);
		if (hs.flags & F_ERROR) return 0;
	}
	return size;
}

/**
 *  Do what the patcher does: move the code to be overwritten, append a jump to the rest and overwrite the original
 */
static uint8_t *route(const Code &code, size_t min) {
	auto org = memory + OrgOff, trampoline = memory + TrampolineOff;
	memset(memory, 0xCC, 0x20000);
	memcpy(org, code.data(), code.size());

	size_t size = prologueSize(org, min);
	size_t moved = size ? Relocation::moveInstructions<true>(trampoline, 64, reinterpret_cast<uintptr_t>(trampoline), org,
															 reinterpret_cast<uintptr_t>(org), size, hde_disasm) : 0;
	if (!moved) return nullptr;

	trampoline[moved] = 0xE9;
	auto diff = static_cast<int32_t>((org + size) - (trampoline + moved + 5));
	memcpy(&trampoline[moved + 1], &diff, sizeof(diff));
	memset(org, 0xCC, min);
	return trampoline;
}

static void run(const char *name, const Code &code, const std::vector<std::pair<uint64_t, uint64_t>> &results) {
	for (size_t min : {5, 6, 14}) {
		auto func = route(code, min);
		for (auto &r : results) {
			checks++;
			uint64_t ret = func ? reinterpret_cast<uint64_t (*)(uint64_t)>(func)(r.first) : 0;
			if (!func || ret != r.second) {
				failures++;
				fprintf(stderr, "FAIL %s with %zu bytes: f(%llu) is %llu instead of %llu%s\n", name, min, (unsigned long long)r.first,
						(unsigned long long)ret, (unsigned long long)r.second, func ? "" : ", not routed");
			}
		}
	}
}

int main() {
	testCommon();

	// IOPMrootDomain::setMaintenanceWakeCalendar in macOS 26, it was not possible to route this one
	expect("setMaintenanceWakeCalendar", {0x48, 0x85, 0xf6, 0x74, 0x65, 0x55}, {0x48, 0x85, 0xf6, 0x0f, 0x84, 0x61, 0x00, 0xff, 0xff, 0x55});
	// IOHibernateSystemWake
	expect("IOHibernateSystemWake", {0x55, 0x48, 0x89, 0xe5, 0x53, 0x50, 0x83, 0x3d, 0xeb, 0x26, 0x42, 0x00, 0x03, 0x75, 0x22},
		   {0x55, 0x48, 0x89, 0xe5, 0x53, 0x50, 0x83, 0x3d, 0xeb, 0x26, 0x41, 0x00, 0x03, 0x0f, 0x85, 0x1e, 0x00, 0xff, 0xff});
	expect("mov rax, [rip+disp32]", {0x48, 0x8b, 0x05, 0, 0, 1, 0}, {0x48, 0x8b, 0x05, 0, 0, 0, 0});
	expect("cmp word [rip+disp32], imm16", {0x66, 0x81, 0x3d, 0, 0, 1, 0, 1, 2}, {0x66, 0x81, 0x3d, 0, 0, 0, 0, 1, 2});
	expect("mov qword [rip+disp32], imm32", {0x48, 0xc7, 0x05, 0, 0, 1, 0, 1, 2, 3, 4}, {0x48, 0xc7, 0x05, 0, 0, 0, 0, 1, 2, 3, 4});
	expect("[rip+disp32] after a longer jump", {0x74, 0x40, 0x48, 0x8b, 0x05, 0, 0, 1, 0},
		   {0x0f, 0x84, 0x3c, 0x00, 0xff, 0xff, 0x48, 0x8b, 0x05, 0xfc, 0xff, 0xff, 0xff});
	expect("[rbp+disp32]", {0x48, 0x8b, 0x85, 0, 0, 1, 0}, {0x48, 0x8b, 0x85, 0, 0, 1, 0});
	expect("je too far", {0x74, 0x65}, {}, 0x10000, 0x200000000);
	expect("[rip+disp32] too far", {0x48, 0x8b, 0x05, 0, 0, 1, 0}, {}, 0x10000, 0x200000000);

#ifdef __x86_64__
	memory = static_cast<uint8_t *>(mmap(nullptr, 0x20000, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0));
	if (memory == MAP_FAILED) {
		perror("mmap");
		return 1;
	}

	run("null check", {
		0x48, 0x85, 0xff,             // test rdi, rdi
		0x74, 0x0f,                   // je zero
		0x55,                         // push rbp
		0x48, 0x89, 0xe5,             // mov rbp, rsp
		0x90, 0x90, 0x90, 0x90, 0x90,
		0x48, 0x8d, 0x47, 0x07,       // lea rax, [rdi+7]
		0x5d, 0xc3,                   // pop rbp; ret
		0xb8, 0x2a, 0, 0, 0, 0xc3,    // zero: mov eax, 42; ret
	}, {{0, 42}, {1, 8}, {100, 107}});
	run("rip-relative compare", {
		0x55,                                     // push rbp
		0x48, 0x89, 0xe5,                         // mov rbp, rsp
		0x90, 0x90,
		0x83, 0x3d, 0x0c, 0, 0, 0, 0x03,          // cmp dword [rip+12], 3
		0x75, 0x02,                               // jne skip
		0xff, 0xc7,                               // inc edi
		0x89, 0xf8, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, // skip: mov eax, edi; pop rbp; ret
		0x03, 0, 0, 0,                            // data
	}, {{1, 2}, {5, 6}});
	run("jrcxz", {
		0x48, 0x89, 0xf9,             // mov rcx, rdi
		0xe3, 0x0f,                   // jrcxz zero
		0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
		0xb8, 0x01, 0, 0, 0, 0xc3,    // mov eax, 1; ret
		0xb8, 0x02, 0, 0, 0, 0xc3,    // zero: mov eax, 2; ret
	}, {{0, 2}, {1, 1}});
#endif

	printf("relocate64: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}

#endif
