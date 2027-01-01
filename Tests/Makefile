# Host tests, no kernel is needed.
#   make -C Tests                  # everything
#   make -C Tests test-hde         # instruction lengths of hde
#   make -C Tests test-relocate    # moving the beginning of routed functions to a trampoline
# make predefines CC and CXX, so ?= would have no effect
ifeq ($(origin CC),default)
CC = clang
endif
ifeq ($(origin CXX),default)
CXX = clang++
endif
SAN = -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined
CXXFLAGS = -std=c++17 -g -O1 -Wall -Wextra -Wno-unused-parameter $(SAN)

all: test-hde test-relocate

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
	rm -rf build

.PHONY: all test-hde test-relocate clean
