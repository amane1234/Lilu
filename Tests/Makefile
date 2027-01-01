# Host tests, no kernel is needed.
#   make -C Tests                  # everything
#   make -C Tests test-hde         # instruction lengths of hde
# make predefines CC and CXX, so ?= would have no effect
ifeq ($(origin CC),default)
CC = clang
endif

all: test-hde

build/hde_test: HdeTest.c HdeTest32.c ../hde/hde64.c ../hde/hde64.h ../hde/table64.h ../hde/hde32.c ../hde/hde32.h ../hde/table32.h
	mkdir -p build
	$(CC) -std=gnu11 -g -O1 -Wall -Wextra HdeTest.c HdeTest32.c -o $@

test-hde: build/hde_test
	./build/hde_test

clean:
	rm -rf build

.PHONY: all test-hde clean
