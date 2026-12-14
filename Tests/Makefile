# Host tests of the Rust Mach-O reader (LiluMachCoreRust) against the C++ it replaced (MachReference.hpp).
#   make -C Tests test-rust            # needs cargo (rustup) on PATH
#   make -C Tests test-rust CASES=1000000
CXX ?= clang++
CASES ?= 200000
# alignment: the original reads 64-bit fields of 4-aligned load commands through typed pointers (fine on x86, the
# port uses unaligned reads), so only that check is off
SAN = -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined
CXXFLAGS = -std=c++17 -g -O1 -Wall -Wextra -Wno-unused-parameter $(SAN)
RUST_OBJ = ../LiluMachCoreRust/target/obj/lilu_mach_core.o

all: test-rust

build/rust-object: ../LiluMachCoreRust/src/lib.rs ../LiluMachCoreRust/build-object.sh
	cd ../LiluMachCoreRust && ./build-object.sh
	mkdir -p build && touch $@

build/mach_diff: MachDiff.cpp MachReference.hpp MachCompat.h ../Lilu/Sources/kern_mach_core.h build/rust-object
	$(CXX) $(CXXFLAGS) MachDiff.cpp $(RUST_OBJ) -o $@

test-rust: build/mach_diff
	cd ../LiluMachCoreRust && cargo test --lib
	CASES=$(CASES) ./build/mach_diff

clean:
	rm -rf build ../LiluMachCoreRust/target

.PHONY: all test-rust clean
