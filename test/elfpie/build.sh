#!/bin/bash
# Regenerates the position-independent executable fixtures in this directory.
# Requires `gcc` and GNU `ld` with `elf_i386` support (no 32-bit libc needed).
#   - `pie_x86_64`: a PIE linked against glibc; `ET_DYN` with `DF_1_PIE` set in
#     `DT_FLAGS_1`.
#   - `pie_i686`: a freestanding 32-bit PIE with its own `_start`; `ET_DYN` with
#     `DF_1_PIE`, and a `PT_INTERP` segment.
#   - `pie_noflag_x86_64`: an executable linked as a shared object, with an
#     entry point and a `PT_INTERP` segment but no `DF_1_PIE`, like PIEs linked
#     by LLD before version 11.  Its `.interp` section is defined in C, the way
#     glibc's `libc.so.6` gets one.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

echo 'int main(void) { return 0; }' > "${tmp}/main.c"
echo 'void _start(void) { for (;;) {} }' > "${tmp}/start.c"

gcc -O2 -fPIE -pie -Wl,--build-id=none -s -o pie_x86_64 "${tmp}/main.c"
gcc -m32 -O2 -fPIE -pie -nostdlib -Wl,--build-id=none -s \
    -Wl,--dynamic-linker=/lib/ld-linux.so.2 -o pie_i686 "${tmp}/start.c"
cat > "${tmp}/noflag.c" <<'SRC'
const char interp[] __attribute__((section(".interp"))) = "/lib64/ld-linux-x86-64.so.2";
void _start(void) { for (;;) {} }
SRC
gcc -O2 -fPIC -shared -nostdlib -Wl,--build-id=none -s -Wl,-e,_start \
    -o pie_noflag_x86_64 "${tmp}/noflag.c"
