# Host tests of the Rust code in LiluMachCoreRust against the C and C++ it replaced: the Mach-O reader
# (MachReference.hpp) and the LZVN/LZSS decoders (lzvn/lzvn.c, CompressionReference.hpp).
# The kext has only the Rust code, the C and C++ are kept here for comparison.
#   make -C Tests test-rust            # needs cargo (rustup) on PATH
#   make -C Tests test-rust CASES=1000000
# and of the instruction lengths of hde, which needs no cargo:
#   make -C Tests test-hde
# and of moving the beginning of routed functions to a trampoline, no cargo either:
#   make -C Tests test-relocate
# make predefines CC and CXX, so ?= would have no effect
ifeq ($(origin CXX),default)
CXX = clang++
endif
ifeq ($(origin CC),default)
CC = clang
endif
CASES ?= 200000
# alignment: the original reads 64-bit fields of 4-aligned load commands through typed pointers (fine on x86, the
# port uses unaligned reads), so only that check is off
SAN = -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined
CXXFLAGS = -std=c++17 -g -O1 -Wall -Wextra -Wno-unused-parameter $(SAN)
RUST_OBJ = ../LiluMachCoreRust/target/obj/lilu_mach_core.o
RUST_SRC = $(wildcard ../LiluMachCoreRust/src/*.rs)

all: test-hde test-relocate test-rust

build/rust-object: $(RUST_SRC) ../LiluMachCoreRust/build-object.sh
	cd ../LiluMachCoreRust && ./build-object.sh
	mkdir -p build && touch $@

build/mach_diff: MachDiff.cpp MachReference.hpp MachCompat.h ../Lilu/Sources/kern_mach_core.h build/rust-object
	$(CXX) $(CXXFLAGS) MachDiff.cpp $(RUST_OBJ) -o $@

# lzvn.c as the kext built it, with stand-ins for its two kernel headers
build/lzvn.o: lzvn/lzvn.c lzvn/lzvn.h
	mkdir -p build
	$(CC) -std=gnu11 -g -O1 -w $(SAN) -idirafter compat -Ilzvn -c lzvn/lzvn.c -o $@

build/compression_diff: CompressionDiff.cpp CompressionReference.hpp ../Lilu/Sources/kern_compression_core.h build/lzvn.o build/rust-object
	$(CXX) $(CXXFLAGS) -Wno-sign-compare -Wno-parentheses CompressionDiff.cpp build/lzvn.o $(RUST_OBJ) -o $@

test-rust: build/mach_diff build/compression_diff
	cd ../LiluMachCoreRust && cargo test --lib
	CASES=$(CASES) ./build/mach_diff
	CASES=$(CASES) ./build/compression_diff

build/hde_test: HdeTest.c HdeTest32.c ../hde/hde64.c ../hde/hde64.h ../hde/table64.h ../hde/hde32.c ../hde/hde32.h ../hde/table32.h
	mkdir -p build
	$(CC) -std=gnu11 -g -O1 -Wall -Wextra HdeTest.c HdeTest32.c -o $@

test-hde: build/hde_test
	./build/hde_test

build/hde%.o: ../hde/hde%.c ../hde/hde%.h ../hde/table%.h
	mkdir -p build
	$(CC) -std=gnu11 -g -O1 -w -D_M_X64 -D_M_IX86 -c $< -o $@

RELOCATE_DEPS = RelocateTest.cpp ../Lilu/Sources/kern_relocate.hpp

build/relocate_test64: $(RELOCATE_DEPS) build/hde64.o
	$(CXX) $(CXXFLAGS) RelocateTest.cpp build/hde64.o -o $@

build/relocate_test32: $(RELOCATE_DEPS) build/hde32.o
	$(CXX) $(CXXFLAGS) -DRELOCATE_TEST_32 RelocateTest.cpp build/hde32.o -o $@

test-relocate: build/relocate_test64 build/relocate_test32
	./build/relocate_test64
	./build/relocate_test32

clean:
	rm -rf build ../LiluMachCoreRust/target

.PHONY: all test-rust test-hde test-relocate clean
