# Host tests of the Rust code in LiluMachCoreRust against the C and C++ it replaced: the Mach-O reader
# (MachReference.hpp) and the LZVN/LZSS decoders (lzvn/lzvn.c, CompressionReference.hpp).
#   make -C Tests test-rust            # needs cargo (rustup) on PATH
#   make -C Tests test-rust CASES=1000000
CXX ?= clang++
CC ?= clang
CASES ?= 200000
# alignment: the original reads 64-bit fields of 4-aligned load commands through typed pointers (fine on x86, the
# port uses unaligned reads), so only that check is off
SAN = -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined
CXXFLAGS = -std=c++17 -g -O1 -Wall -Wextra -Wno-unused-parameter $(SAN)
RUST_OBJ = ../LiluMachCoreRust/target/obj/lilu_mach_core.o
RUST_SRC = $(wildcard ../LiluMachCoreRust/src/*.rs)

all: test-rust

build/rust-object: $(RUST_SRC) ../LiluMachCoreRust/build-object.sh
	cd ../LiluMachCoreRust && ./build-object.sh
	mkdir -p build && touch $@

build/mach_diff: MachDiff.cpp MachReference.hpp MachCompat.h ../Lilu/Sources/kern_mach_core.h build/rust-object
	$(CXX) $(CXXFLAGS) MachDiff.cpp $(RUST_OBJ) -o $@

# lzvn.c as the kext builds it, with stand-ins for its two kernel headers
build/lzvn.o: ../lzvn/lzvn.c ../lzvn/lzvn.h
	mkdir -p build
	$(CC) -std=gnu11 -g -O1 -w $(SAN) -idirafter compat -I../lzvn -c ../lzvn/lzvn.c -o $@

build/compression_diff: CompressionDiff.cpp CompressionReference.hpp ../Lilu/Sources/kern_compression_core.h build/lzvn.o build/rust-object
	$(CXX) $(CXXFLAGS) -Wno-sign-compare -Wno-parentheses CompressionDiff.cpp build/lzvn.o $(RUST_OBJ) -o $@

test-rust: build/mach_diff build/compression_diff
	cd ../LiluMachCoreRust && cargo test --lib
	CASES=$(CASES) ./build/mach_diff
	CASES=$(CASES) ./build/compression_diff

clean:
	rm -rf build ../LiluMachCoreRust/target

.PHONY: all test-rust clean
