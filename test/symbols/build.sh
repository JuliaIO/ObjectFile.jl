#!/bin/bash
# Regenerates the object file fixtures in this directory, which define a symbol of each
# binding.  Requires `g++` (as Clang does not write GNU unique symbols) and `clang++`.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

cat > "${tmp}/symbols.cpp" <<'SRC'
extern "C" {
int global_fn(void) { return 1; }
__attribute__((weak)) int weak_fn(void) { return 2; }
__attribute__((used)) static int local_fn(void) { return 3; }
}
#ifdef __ELF__
inline int unique_var = 4;
int *use_unique_var(void) { return &unique_var; }
#endif
SRC

g++ -std=c++17 -O2 -fPIC -c -o elf.o "${tmp}/symbols.cpp"
clang++ --target=x86_64-pc-windows-msvc -mno-incremental-linker-compatible -O2 -c \
    -o coff.obj "${tmp}/symbols.cpp"
clang++ --target=x86_64-apple-macos11 -O2 -c -o macho.o "${tmp}/symbols.cpp"
