#!/usr/bin/env bash
# stubs/build.sh — cross-compile all four loader stubs into .bin files
#
# Requires mingw-w64:
#   Ubuntu/Debian: apt-get install gcc-mingw-w64
#   Arch:          pacman -S mingw-w64-gcc
#   macOS (brew):  brew install mingw-w64
#
# Output: ../bin/peload.x86.bin  ../bin/peload.x64.bin
#         ../bin/dotnet.x86.bin  ../bin/dotnet.x64.bin

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$SCRIPT_DIR/src"
BIN_DIR="$SCRIPT_DIR/../bin"

#PP_X64="x86_64-w64-mingw32-g++"
#PP_X86="i686-w64-mingw32-g++"
CC_X64="x86_64-w64-mingw32-gcc"
CC_X86="i686-w64-mingw32-gcc"
OBJCOPY_X64="x86_64-w64-mingw32-objcopy"
OBJCOPY_X86="i686-w64-mingw32-objcopy"

# Common flags: no CRT, no stack protector, optimise for size, PIC
CFLAGS_COMMON="-Os -nostdlib -fno-stack-protector -fPIC \
               -fno-asynchronous-unwind-tables \
               -fno-exceptions \
               -Wall -Wno-unused-function \
               -I${SRC_DIR}"

CFLAGS_X64="-mno-sse"
CFLAGS_X86=""

# Linker flags: no stdlib, single .text section, entry at loader_main
LDFLAGS="-nostdlib -Wl,--entry=loader_main -Wl,-Ttext=0x0 \
         -Wl,--strip-all -Wl,-N"

check_tools() {
    local missing=0
    for t in "$CC_X64" "$CC_X86" "$OBJCOPY_X64" "$OBJCOPY_X86"; do
        if ! command -v "$t" &>/dev/null; then
            echo "ERROR: missing tool: $t" >&2
            missing=1
        fi
    done
    if [[ $missing -eq 1 ]]; then
        echo "" >&2
        echo "Install mingw-w64 and re-run. Example:" >&2
        echo "  Ubuntu/Debian: sudo apt-get install gcc-mingw-w64" >&2
        echo "  macOS:         brew install mingw-w64" >&2
        exit 1
    fi
}

build_stub() {
    local name="$1"    # e.g. peload or dotnet
    local arch="$2"    # x86 or x64
    local src="$SRC_DIR/${name}.c"
#    local cpp_src="$SRC_DIR/${name}.cpp"
    local obj="/tmp/${name}.${arch}.o"
    local elf="/tmp/${name}.${arch}.elf"
    local out="$BIN_DIR/${name}.${arch}.bin"

    echo "  Building ${name}.${arch}.bin ..."

    if [[ "$arch" == "x64" ]]; then
        CC="$CC_X64"
#        PP="$PP_X64"
        OBJCOPY="$OBJCOPY_X64"
        EXTRA="$CFLAGS_X64 -D_WIN64"
    else
        CC="$CC_X86"
#        PP="$PP_X86"
        OBJCOPY="$OBJCOPY_X86"
        EXTRA="$CFLAGS_X86"
    fi

    # Compile to object
    $CC $CFLAGS_COMMON $EXTRA -c -o "$obj" "$src"
    
    # Compile cpp stubs to object 
    # $PP $CFLAGS_COMMON $EXTRA -c -o "$obj" "$cpp_src"

    # Link: produce minimal PE with only .text
    $CC $CFLAGS_COMMON $EXTRA $LDFLAGS -o "$elf" "$obj"

    # Extract raw .text section = position-independent shellcode
    $OBJCOPY -O binary --only-section=.text "$elf" "$out"

    echo "    -> $(wc -c < "$out") bytes"
    rm -f "$obj" "$elf"
}

echo "Building PE loader stubs..."
mkdir -p "$BIN_DIR"
check_tools

build_stub peload  x86
build_stub peload  x64
build_stub dotnet  x86
build_stub dotnet  x64
build_stub rdlload x86
build_stub rdlload x64

echo ""
echo "Done. Output in $BIN_DIR/"
ls -lh "$BIN_DIR"/*.bin 2>/dev/null || true
