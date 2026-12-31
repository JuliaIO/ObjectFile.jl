#!/bin/bash
# Regenerates the Mach-O dylib fixtures in this directory, which load dylibs by each
# kind of load command.  Requires `clang`, `lld`, `obj2yaml` and `yaml2obj`.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

# `link <name> <output> [args]` links `<name>.o` as `@rpath/lib<name>.dylib`
link() {
    local name="$1" out="$2"
    shift 2
    echo "int ${name}(void) { return 1; }" |
        clang --target=x86_64-apple-macos11 -O2 -c -x c -o "${tmp}/${name}.o" -
    lld -flavor darwin -arch x86_64 -platform_version macos 11.0 11.0 -dylib \
        -install_name "@rpath/lib${name}.dylib" -o "${out}" "${tmp}/${name}.o" "$@"
}

for kind in plain weak reexport lazy upward; do
    link "${kind}" "${tmp}/lib${kind}.dylib"
done
link foo libfoo.dylib "${tmp}/libplain.dylib" -weak_library "${tmp}/libweak.dylib" \
    -reexport_library "${tmp}/libreexport.dylib"

# LLD does not write these kinds of load command, so change them with `yaml2obj`
link bar "${tmp}/libbar.dylib" "${tmp}/liblazy.dylib" "${tmp}/libupward.dylib"
obj2yaml "${tmp}/libbar.dylib" |
    sed -e '0,/LC_LOAD_DYLIB/s//LC_LAZY_LOAD_DYLIB/' \
        -e '0,/LC_LOAD_DYLIB/s//LC_LOAD_UPWARD_DYLIB/' |
    yaml2obj -o libbar.dylib -
