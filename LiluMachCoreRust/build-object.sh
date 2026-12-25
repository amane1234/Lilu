#!/bin/sh
# Builds lilu_mach_core.o: one object with the functions of kern_mach_core.h and kern_compression_core.h and nothing
# else, the file to link into Lilu.kext.
#
#   ./build-object.sh                              # for the host (tests): target/obj/lilu_mach_core.o
#   TARGET=x86_64-apple-darwin ./build-object.sh   # for the kext: target/obj/$TARGET/lilu_mach_core.o
#   TARGET=i686-apple-darwin ./build-object.sh     # for the 32-bit (ACID32) slice of the kext
#
# With rustup the missing parts of the toolchain are installed. There is no prebuilt core library for
# i686-apple-darwin, so it is built from the rust-src component. That is an unstable option of cargo,
# RUSTC_BOOTSTRAP allows it with a stable toolchain.
#
# It fails if the object needs a symbol the kernel does not export: the compiler may call the memory
# functions below (they are in libkern); anything else (panic, unwinding, formatting, 128-bit division, ...)
# means a code change pulled in the Rust runtime. NM is the nm to use (llvm-nm for a kext object on Linux).
set -eu
cd "$(dirname "$0")"
TARGET=${TARGET:-}
NM=${NM:-nm}
out=target/obj/${TARGET:+$TARGET/}lilu_mach_core.o
mkdir -p "$(dirname "$out")"
rm -f "$out"

# no-redzone: kernel code must not use the red zone below the stack pointer (clang -mkernel does the same)
rustflags="-C lto=fat -C embed-bitcode=yes -C no-redzone=yes"
cargoflags=
case $TARGET in
    '') ;;
    i686-apple-darwin)
        if command -v rustup >/dev/null 2>&1 && ! rustup component list --installed | grep -q '^rust-src'; then
            rustup component add rust-src
        fi
        if [ ! -d "$(rustc --print sysroot)/lib/rustlib/src/rust/library/core" ]; then
            echo "error: the 32-bit build needs the rust-src component (rustup component add rust-src)" >&2
            exit 1
        fi
        export RUSTC_BOOTSTRAP=1
        cargoflags="-Zbuild-std=core"
        # like the C++ of this slice: no position independent code, no unwind tables, nothing newer than SSE2
        rustflags="$rustflags -C relocation-model=static -C force-unwind-tables=no -C target-cpu=pentium4"
        ;;
    *)
        if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx "$TARGET"; then
            rustup target add "$TARGET"
        fi
        ;;
esac

# cargo does not run rustc again for an unchanged crate, and then no object is written
touch src/lib.rs
# shellcheck disable=SC2086
cargo rustc --release --lib --crate-type=staticlib $cargoflags ${TARGET:+--target "$TARGET"} -- \
    $rustflags --emit=obj="$out"

# on their own, so that a failure of nm stops the script
undefined=$($NM -u "$out")
exported=$($NM -g --defined-only "$out")
undefined=$(echo "$undefined" | awk 'NF {print $NF}' | sort -u)
echo "undefined symbols: $(echo $undefined | tr '\n' ' ')"
for symbol in $undefined; do
    case $symbol in
        memset|memcpy|memmove|memcmp|bcmp|_memset|_memcpy|_memmove|_memcmp|_bcmp|_bzero) ;;
        # not exported by the 32-bit kernels
        ___bzero) [ "$TARGET" != i686-apple-darwin ] || { echo "unexpected undefined symbol: $symbol" >&2; exit 1; } ;;
        *) echo "unexpected undefined symbol: $symbol" >&2; exit 1 ;;
    esac
done
echo "exported symbols: $(echo "$exported" | awk '{print $NF}' | sort | tr '\n' ' ')"
