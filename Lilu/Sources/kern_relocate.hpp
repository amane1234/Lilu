//
//  kern_relocate.hpp
//  Lilu
//
//  Moves the first instructions of a function to a trampoline. Instructions that refer to memory relative to
//  themselves are fixed, and short jumps, which cannot reach the original code from there, are made long.
//  This is separate from kern_patcher.cpp to let Tests/RelocateTest.cpp check it on the host.
//
//  hde32.h or hde64.h must be included first.
//

#ifndef kern_relocate_hpp
#define kern_relocate_hpp

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace Relocation {
	/**
	 *  More than enough for the instructions covered by a long jump, which is 14 bytes long
	 */
	static constexpr size_t MaxInstructions {32};

	/**
	 *  Check for a jump with 8-bit displacement
	 */
	template <typename T>
	static inline bool isShortJump(const T &hs) {
		return (hs.flags & F_RELATIVE) && (hs.flags & F_IMM8);
	}

	/**
	 *  Obtain the destination of a relative instruction as an offset from the first instruction
	 *
	 *  @param hs    disassembled instruction
	 *  @param next  offset of the next instruction
	 */
	template <typename T>
	static inline int64_t getTarget(const T &hs, size_t next) {
		return static_cast<int64_t>(next) +
			(isShortJump(hs) ? static_cast<int8_t>(hs.imm.imm8) : static_cast<int32_t>(hs.imm.imm32));
	}

	/**
	 *  Obtain instruction size after making its short jump long, 0 if there is no way to do it
	 */
	template <typename T>
	static inline size_t getLongJumpSize(const T &hs, size_t len) {
		if (hs.opcode >= 0x70 && hs.opcode <= 0x7F) return 6; // jcc rel32
		if (hs.opcode == 0xEB) return 5; // jmp rel32
		// loopne, loope, loop, jcxz have no long form: <insn> +2; jmp short +5; jmp rel32
		if (hs.opcode >= 0xE0 && hs.opcode <= 0xE3) return len + 2 + 5;
		return 0;
	}

	/**
	 *  Copy instructions to another address
	 *
	 *  @param dst      buffer for the copied instructions
	 *  @param dstSize  buffer size
	 *  @param dstAddr  address the copied instructions will be executed at
	 *  @param src      original instructions
	 *  @param srcAddr  address of the original instructions
	 *  @param size     size of the original instructions, which must be whole
	 *  @param disasm   hde disassembler function
	 *
	 *  @return size of the copied instructions, it may be larger than the original size, or
	 *          0 if the instructions cannot work at the new address. dst may be changed in this case.
	 */
	template <bool Is64, typename T>
	static size_t moveInstructions(uint8_t *dst, size_t dstSize, uint64_t dstAddr, const uint8_t *src, uint64_t srcAddr, size_t size,
								   unsigned int (*disasm)(const void *, T *)) {
		// Offsets of the instructions before and after moving, the last one is for the end of the code
		size_t from[MaxInstructions + 1], to[MaxInstructions + 1];
		size_t num = 0, total = 0;

		// Find out the new instruction sizes
		for (size_t off = 0; off < size; num++) {
			T hs;
			size_t len = disasm(src + off, &hs);
			if (num == MaxInstructions || (hs.flags & F_ERROR) || len == 0 || len > size - off)
				return 0;

			from[num] = off;
			to[num] = total;
			size_t newLen = len;

			if (hs.flags & F_RELATIVE) {
				// With an operand size prefix the branches work differently on Intel and AMD
				if ((hs.flags & F_PREFIX_66) || !(hs.flags & (F_IMM8 | F_IMM32)))
					return 0;

				auto target = getTarget(hs, off + len);
				if (target >= 0 && target <= static_cast<int64_t>(size)) {
					// A call within the copied area obtains its own address, which is different now
					if (hs.opcode == 0xE8)
						return 0;
				} else if (isShortJump(hs)) {
					newLen = getLongJumpSize(hs, len);
					// The latter may only happen with a lot of meaningless prefixes
					if (newLen == 0 || newLen < len)
						return 0;
				}
			}

			off += len;
			total += newLen;
		}

		from[num] = size;
		to[num] = total;

		if (num == 0 || total > dstSize)
			return 0;

		for (size_t i = 0; i < num; i++) {
			T hs;
			size_t len = disasm(src + from[i], &hs);
			auto insn = dst + to[i];
			// Displacements are relative to the next instruction
			uint64_t next = dstAddr + to[i + 1];

			memcpy(insn, src + from[i], len);

			// Position of the 32-bit displacement to write, and the address it has to refer to
			uint8_t *disp = nullptr;
			uint64_t address = 0;

			if (hs.flags & F_RELATIVE) {
				auto target = getTarget(hs, from[i + 1]);
				if (target >= 0 && target <= static_cast<int64_t>(size)) {
					// Jumps within the copied area, including the jump back following it, stay there
					size_t t = 0;
					while (t < num && from[t] < static_cast<size_t>(target)) t++;
					// This one would jump into the middle of an instruction
					if (from[t] != static_cast<size_t>(target))
						return 0;

					address = dstAddr + to[t];
					if (isShortJump(hs)) {
						auto diff = static_cast<int64_t>(to[t]) - static_cast<int64_t>(to[i + 1]);
						if (diff != static_cast<int8_t>(diff))
							return 0;
						insn[len - 1] = static_cast<uint8_t>(diff);
					} else {
						disp = insn + len - sizeof(uint32_t);
					}
				} else {
					address = srcAddr + static_cast<uint64_t>(target);
					if (!isShortJump(hs)) {
						disp = insn + len - sizeof(uint32_t);
					} else {
						// The remaining prefixes, i.e. branch hints and BND, are not needed
						if (hs.opcode >= 0x70 && hs.opcode <= 0x7F) {
							insn[0] = 0x0F;
							insn[1] = hs.opcode + 0x10;
						} else if (hs.opcode == 0xEB) {
							insn[0] = 0xE9;
						} else {
							insn[len - 1] = 2;
							insn[len] = 0xEB;
							insn[len + 1] = 5;
							insn[len + 2] = 0xE9;
						}
						disp = dst + to[i + 1] - sizeof(uint32_t);
					}
				}
			} else if (Is64 && (hs.flags & F_MODRM) && (hs.flags & F_DISP32) && hs.modrm_mod == 0 && hs.modrm_rm == 5) {
				// EIP-relative addresses are truncated, they cannot refer to the kernel
				if (hs.flags & F_PREFIX_67)
					return 0;
				// The displacement is followed only by the immediate value
				disp = insn + len - sizeof(uint32_t);
				if (hs.flags & F_IMM8) disp -= sizeof(uint8_t);
				if (hs.flags & F_IMM16) disp -= sizeof(uint16_t);
				if (hs.flags & F_IMM32) disp -= sizeof(uint32_t);
				address = srcAddr + from[i + 1] + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(hs.disp.disp32)));
			}

			if (disp) {
				auto diff = static_cast<int64_t>(address - next);
				auto value = static_cast<int32_t>(diff);
				// 32-bit addresses wrap around, so everything is reachable
				if (Is64 && value != diff)
					return 0;
				memcpy(disp, &value, sizeof(value));
			}
		}

		return total;
	}
}

#endif /* kern_relocate_hpp */
