#!/bin/bash
# Regenerates the DLL fixtures in this directory, and the import libraries that
# GNU `ld` writes for them.  Requires MinGW `gcc` for x86_64 and i686.
#
# The DLLs link no C runtime, so they import nothing.  `foo.def` exports a function,
# a variable, a function by ordinal only and a forwarder.  It also names the DLL
# `libfoo.dll`, which is not the name of its file.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

cat > "${tmp}/foo.c" <<'END'
int foo(int x) { return x + 1; }
int bar = 3;
int baz(void) { return 7; }
int __stdcall qux(int a, int b) { return a + b; }
int __stdcall DllMain(void *dll, unsigned reason, void *reserved) { return 1; }
END

for arch in x86_64 i686; do
    # (i686 decorates `__stdcall` functions with the size of their arguments)
    qux=qux
    entry=DllMain
    if [[ "${arch}" == i686 ]]; then
        qux="qux@8"
        entry="_DllMain@12"
    fi
    printf 'LIBRARY libfoo.dll\nEXPORTS\nfoo\nbar DATA\nbaz @7 NONAME\n%s\nfwd = KERNEL32.GetTickCount\n' \
           "${qux}" > "${tmp}/foo.def"
    # (`--kill-at` exports `qux@8` as `qux`; `--no-insert-timestamp` keeps the DLL reproducible)
    "${arch}-w64-mingw32-gcc" -O2 -shared -nostdlib -s -o "foo_${arch}.dll" \
        "${tmp}/foo.c" "${tmp}/foo.def" \
        -Wl,--entry="${entry}",--kill-at,--no-insert-timestamp \
        -Wl,--out-implib,"foo_${arch}.dll.a"
done

# `lld-link` merges the import table into `.rdata`, and leaves it out of a DLL that
# imports nothing.  `foo_lld.dll` imports nothing, `bar_lld.dll` imports `KERNEL32.dll`.
# (Requires `clang`, `lld-link` and `llvm-dlltool`; `/brepro` keeps the DLLs reproducible.)
echo 'int foo(int x) { return x + 1; }' > "${tmp}/foo.c"
echo 'unsigned GetTickCount(void); unsigned bar(void) { return GetTickCount(); }' > "${tmp}/bar.c"
printf 'LIBRARY KERNEL32.dll\nEXPORTS\nGetTickCount\n' > "${tmp}/kernel32.def"
llvm-dlltool -m i386:x86-64 -d "${tmp}/kernel32.def" -l "${tmp}/kernel32.lib"
for src in foo bar; do
    clang --target=x86_64-pc-windows-msvc -O2 -mno-incremental-linker-compatible \
          -c -o "${tmp}/${src}.obj" "${tmp}/${src}.c"
    lld-link /dll /noentry /nodefaultlib /brepro /export:"${src}" /out:"${src}_lld.dll" \
             /implib:"${tmp}/${src}_lld.lib" "${tmp}/${src}.obj" "${tmp}/kernel32.lib"
done

# DLLs that load `KERNEL32.dll` once they first call into it, rather than importing it
for arch in x86_64 i686; do
    machine=i386:x86-64
    symbol=GetTickCount
    helper=__delayLoadHelper2
    if [[ "${arch}" == i686 ]]; then
        machine=i386
        symbol="GetTickCount@0"
        helper=___delayLoadHelper2@8
    fi
    printf 'LIBRARY KERNEL32.dll\nEXPORTS\n%s\n' "${symbol}" > "${tmp}/kernel32.def"
    llvm-dlltool -m "${machine}" -k -d "${tmp}/kernel32.def" -l "${tmp}/kernel32.lib"
    cat > "${tmp}/delay.c" <<'END'
unsigned __stdcall GetTickCount(void);
unsigned delay(void) { return GetTickCount(); }
void *__stdcall __delayLoadHelper2(const void *descriptor, void **address) { return 0; }
END
    clang --target="${arch}-pc-windows-msvc" -O2 -mno-incremental-linker-compatible \
          -c -o "${tmp}/delay.obj" "${tmp}/delay.c"
    lld-link /dll /noentry /nodefaultlib /brepro /export:delay /delayload:KERNEL32.dll \
             /include:"${helper}" /out:"delay_${arch}.dll" /implib:"${tmp}/delay.lib" \
             "${tmp}/delay.obj" "${tmp}/kernel32.lib"
done

# DLLs that import a function by name, and another by ordinal only
for arch in x86_64 i686; do
    machine="$(case "${arch}" in x86_64) echo i386:x86-64;; i686) echo i386;; esac)"
    printf 'LIBRARY foo.dll\nEXPORTS\nfoo\nbaz @7 NONAME\n' > "${tmp}/foo.def"
    llvm-dlltool -m "${machine}" -d "${tmp}/foo.def" -l "${tmp}/foo.lib"
    echo 'int foo(void); int baz(void); int bar(void) { return foo() + baz(); }' |
        clang --target="${arch}-pc-windows-msvc" -O2 -mno-incremental-linker-compatible \
              -c -x c -o "${tmp}/ordinal.obj" -
    lld-link /dll /noentry /nodefaultlib /brepro /export:bar /out:"ordinal_${arch}.dll" \
             /implib:"${tmp}/ordinal.lib" "${tmp}/ordinal.obj" "${tmp}/foo.lib"
done
