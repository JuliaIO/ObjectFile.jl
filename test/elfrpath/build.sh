#!/bin/bash
# Regenerates the ELF library fixtures in this directory.  Requires `gcc`, GNU `ld`
# and `yaml2obj`.  `ld` writes either `DT_RUNPATH` or `DT_RPATH`, so `both.so` is made
# with `yaml2obj` instead.
set -euo pipefail
cd "$(dirname "$0")"

link() {
    echo 'int foo(void) { return 1; }' |
        gcc -O2 -fPIC -shared -nostdlib -s -Wl,--build-id=none -x c -o "$1" - "${@:2}"
}
link runpath.so -Wl,--enable-new-dtags,-rpath,'$ORIGIN/a:${ORIGIN}/b'
link rpath.so -Wl,--disable-new-dtags,-rpath,'$ORIGIN/c'

yaml2obj -o both.so - <<YAML
--- !ELF
FileHeader:
  Class:   ELFCLASS64
  Data:    ELFDATA2LSB
  Type:    ET_DYN
  Machine: EM_X86_64
ProgramHeaders:
  - { Type: PT_LOAD,    Flags: [ PF_R ], VAddr: 0x200, Align: 0x1000, FirstSec: .dynstr, LastSec: .dynamic }
  - { Type: PT_DYNAMIC, Flags: [ PF_R ], VAddr: 0x218, FirstSec: .dynamic, LastSec: .dynamic }
Sections:
  - Name:    .dynstr
    Type:    SHT_STRTAB
    Flags:   [ SHF_ALLOC ]
    Address: 0x200
    Offset:  0x200
    Content: "$(printf '\0$ORIGIN/c\0$ORIGIN/a\0' | od -An -v -tx1 | tr -d ' \n')"
  - Name:    .dynamic
    Type:    SHT_DYNAMIC
    Flags:   [ SHF_ALLOC ]
    Address: 0x218
    Offset:  0x218
    Link:    .dynstr
    Entries:
      - { Tag: DT_STRTAB,  Value: 0x200 }
      - { Tag: DT_STRSZ,   Value: 21 }
      - { Tag: DT_RPATH,   Value: 1 }
      - { Tag: DT_RUNPATH, Value: 11 }
      - { Tag: DT_NULL,    Value: 0 }
YAML
