#!/bin/bash
# Regenerates the static archive fixtures in this directory.  Requires `clang`,
# `llvm-ar`, `llvm-lib` and `llvm-dlltool`.  The object file names are chosen to
# exercise both short member names and those that need a long name table.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

echo 'int foo(int x) { return x + 1; }' > "${tmp}/foo.c"
echo 'int foo(int x); int bar(int x) { return foo(x) * 2; }' > "${tmp}/bar_with_a_long_name.c"

compile() {
    for src in foo bar_with_a_long_name; do
        clang --target="$@" -O2 -c -o "${tmp}/${src}.o" "${tmp}/${src}.c"
    done
}
# `archive <format> <output> [ops]`, where `ops` defaults to `rcsD` (with a symbol table)
archive() {
    local format="$1" out="$2" ops="${3:-rcsD}"
    rm -f "${out}"
    (cd "${tmp}" && llvm-ar --format="${format}" "${ops}" "${OLDPWD}/${out}" foo.o bar_with_a_long_name.o)
}

compile x86_64-linux-gnu
archive gnu libfoo_gnu.a
archive gnu libfoo_gnu_nosymtab.a rcSD
# (`SYM64_THRESHOLD` forces a 64-bit symbol table)
SYM64_THRESHOLD=0 archive gnu libfoo_gnu64.a
# Some archivers record member paths relative to the archive, so build those beside them
(cd "${tmp}" && llvm-ar --format=gnu --thin rcsD libfoo_thin.a foo.o bar_with_a_long_name.o)
mv "${tmp}/libfoo_thin.a" libfoo_thin.a

compile x86_64-apple-macos
archive darwin libfoo_darwin.a
SYM64_THRESHOLD=0 archive darwin libfoo_darwin64.a
archive bsd libfoo_bsd_nosymtab.a rcSD

# A universal static library: an archive per architecture, in a fat Mach-O file
# (made with `llvm-lipo`)
cp libfoo_darwin.a "${tmp}/libfoo_x86_64.a"
compile arm64-apple-macos
archive darwin libfoo_arm64.a
mv libfoo_arm64.a "${tmp}/libfoo_arm64.a"
llvm-lipo -create "${tmp}/libfoo_x86_64.a" "${tmp}/libfoo_arm64.a" -output libfoo_universal.a
# (slices may also mix archives with Mach-O files, here an object file)
llvm-lipo -create "${tmp}/libfoo_x86_64.a" "${tmp}/foo.o" -output foo_mixed

# (`-mno-incremental-linker-compatible` keeps timestamps out of COFF objects)
compile x86_64-pc-windows-msvc -mno-incremental-linker-compatible
(cd "${tmp}" && llvm-lib /out:foo.lib foo.o bar_with_a_long_name.o)
mv "${tmp}/foo.lib" foo.lib

# An import library: an archive too, but of short import objects
printf 'LIBRARY foo.dll\nEXPORTS\nfoo\nbar\n' > "${tmp}/foo.def"
rm -f libfoo.dll.a
llvm-dlltool -m i386:x86-64 -d "${tmp}/foo.def" -l libfoo.dll.a

# Archives of LLVM bitcode (`-flto`): raw for ELF targets, wrapped for Darwin
for target in x86_64-linux-gnu x86_64-apple-macos; do
    for src in foo bar_with_a_long_name; do
        clang --target="${target}" -O2 -flto -c -o "${tmp}/${src}.o" "${tmp}/${src}.c"
    done
    case "${target}" in
        *linux*) archive gnu libfoo_bitcode.a ;;
        *apple*) archive darwin libfoo_bitcode_darwin.a ;;
    esac
done

# A fat file of bitcode
for arch in x86_64 arm64; do
    clang --target="${arch}-apple-macos" -O2 -flto -c -o "${tmp}/foo_${arch}.o" "${tmp}/foo.c"
done
llvm-lipo -create "${tmp}/foo_x86_64.o" "${tmp}/foo_arm64.o" -output foo_bitcode_universal.o
