#!/bin/bash
# Regenerates the COFF object fixtures in this directory.  Requires `clang`.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

echo 'int foo(int x) { return x + 1; }' > "${tmp}/foo.c"
# (`bar()` calls `foo()`, which it does not define, so it needs a relocation)
echo 'int foo(int x); int bar(int x) { return foo(x) * 2; }' > "${tmp}/bar.c"

# (`-mno-incremental-linker-compatible` keeps timestamps out of COFF objects)
for arch in x86_64 i686 aarch64 thumbv7; do
    for src in foo bar; do
        clang --target="${arch}-pc-windows-msvc" -O2 -mno-incremental-linker-compatible \
              -c -o "${src}_${arch}.obj" "${tmp}/${src}.c"
    done
done

# An object with more relocations than a section header can count (65535)
clang --target=x86_64-pc-windows-msvc -mno-incremental-linker-compatible \
      -c -x assembler -o many_relocations.obj - <<'SRC'
.section .rdata,"dr"
.rept 65536
.rva foo
.endr
SRC
