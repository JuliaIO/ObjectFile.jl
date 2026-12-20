#!/bin/bash
# Regenerates the static archive fixtures in this directory.  Requires `clang`,
# `llvm-ar`, `llvm-lib`, `llvm-dlltool` and MinGW `dlltool` for x86_64 and i686.
# The object file names are chosen to exercise both short member names and those
# that need a long name table.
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

# (`-mno-incremental-linker-compatible` keeps timestamps out of COFF objects)
compile x86_64-pc-windows-msvc -mno-incremental-linker-compatible
(cd "${tmp}" && llvm-lib /out:foo.lib foo.o bar_with_a_long_name.o)
mv "${tmp}/foo.lib" foo.lib

# An import library: an archive too, but of short import objects
printf 'LIBRARY foo.dll\nEXPORTS\nfoo\nbar\n' > "${tmp}/foo.def"
rm -f libfoo.dll.a
llvm-dlltool -m i386:x86-64 -d "${tmp}/foo.def" -l libfoo.dll.a

# Import libraries of a function, a variable, a function by ordinal only, and a
# `__stdcall` function on i686 (where `-k` imports `qux@8` by the name `qux`).
# LLVM uses short import objects, while GNU `dlltool` uses regular objects.
for arch in x86_64 i686 aarch64; do
    qux=qux
    kill_at=()
    if [[ "${arch}" == i686 ]]; then
        qux="qux@8"
        kill_at=(-k)
    fi
    printf 'LIBRARY foo.dll\nEXPORTS\nfoo\nbar DATA\nbaz @7 NONAME\n%s\n' "${qux}" > "${tmp}/foo.def"
    machine="$(case "${arch}" in x86_64) echo i386:x86-64;; i686) echo i386;; aarch64) echo arm64;; esac)"
    llvm-dlltool -m "${machine}" "${kill_at[@]}" -d "${tmp}/foo.def" -l "libfoo_llvm_${arch}.dll.a"
    if [[ "${arch}" != aarch64 ]]; then
        # (`dlltool` names members and symbols after its output)
        (cd "${tmp}" && "${arch}-w64-mingw32-dlltool" "${kill_at[@]}" -d foo.def -l libfoo_gnu.dll.a)
        mv "${tmp}/libfoo_gnu.dll.a" "libfoo_gnu_${arch}.dll.a"
    fi
done

# Import libraries with an alias (`also_foo` imports `foo`), and for delay-loading
for arch in x86_64 i686; do
    machine="$(case "${arch}" in x86_64) echo i386:x86-64;; i686) echo i386;; esac)"
    printf 'LIBRARY foo.dll\nEXPORTS\nfoo\nalso_foo == foo\n' > "${tmp}/foo.def"
    llvm-dlltool -m "${machine}" -d "${tmp}/foo.def" -l "libfoo_alias_llvm_${arch}.dll.a"
    printf 'LIBRARY foo.dll\nEXPORTS\nfoo\nbar DATA\nbaz @7 NONAME\n' > "${tmp}/foo.def"
    (cd "${tmp}" && "${arch}-w64-mingw32-dlltool" -d foo.def --output-delaylib libfoo_delay.dll.a)
    mv "${tmp}/libfoo_delay.dll.a" "libfoo_delay_gnu_${arch}.dll.a"
done

# ARM64EC imports `#foo` by an explicit name (`foo`)
printf 'LIBRARY foo.dll\nEXPORTS\nfoo\n' > "${tmp}/foo.def"
llvm-lib /machine:arm64ec /def:"${tmp}/foo.def" /out:libfoo_llvm_arm64ec.dll.a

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
