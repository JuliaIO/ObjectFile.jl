export COFFImportHeader, COFFImportObject, import_type, import_name_type

# The header of a short import object, from `IMPORT_OBJECT_HEADER` in `winnt.h`
@io struct COFFImportHeader
    Sig1::UInt16
    Sig2::UInt16
    Version::UInt16
    Machine::UInt16
    TimeDateStamp::UInt32
    SizeOfData::UInt32
    OrdinalOrHint::UInt16
    # The import type (2 bits), then the name type (3 bits)
    Flags::UInt16
end

"""
    COFFImportObject

A short import object: one symbol that a DLL exports, in an import library (e.g.
`libfoo.dll.a` or `foo.lib`), which holds one of these per symbol in place of an
object file.  Read one with `readmeta(io, COFFImportObject)`.
"""
struct COFFImportObject
    header::COFFImportHeader
    # The symbol, as the linker knows it
    symbol::String
    # The DLL that exports it
    dll::String
end

header(obj::COFFImportObject) = obj.header

"""
    import_type(obj::COFFImportObject)

What kind of symbol `obj` imports: `IMPORT_OBJECT_CODE`, `IMPORT_OBJECT_DATA` or
`IMPORT_OBJECT_CONST`.
"""
import_type(obj::COFFImportObject) = obj.header.Flags & 0x3

"""
    import_name_type(obj::COFFImportObject)

How `obj`'s symbol is looked up in the DLL, one of the `IMPORT_OBJECT_NAME_TYPE`s
(e.g. `IMPORT_OBJECT_ORDINAL`, `IMPORT_OBJECT_NAME`).
"""
import_name_type(obj::COFFImportObject) = (obj.header.Flags >> 2) & 0x7

"""
    readmeta(io::IO, ::Type{COFFImportObject})

Read a short import object out of `io`.  Throws a `MagicMismatch` if `io` holds
anything else, including the other objects that share its signature (`/bigobj`
objects, and objects built for link-time code generation).
"""
function readmeta(io::IO, ::Type{COFFImportObject})
    header = unpack(io, COFFImportHeader)
    if header.Sig1 != IMAGE_FILE_MACHINE_UNKNOWN || header.Sig2 != 0xffff
        throw(MagicMismatch("Signature ($(header.Sig1), $(header.Sig2)) is not that of a COFF import object"))
    end
    if header.Version != 0
        throw(MagicMismatch("Version $(header.Version) is not that of a COFF import object"))
    end

    # The symbol's name, then the DLL's name, each NUL-terminated
    names = split(String(read(io, header.SizeOfData)), '\0')
    if length(names) < 3
        throw(ArgumentError("COFF import object is missing the name of its symbol or DLL"))
    end
    return COFFImportObject(header, names[1], names[2])
end

function show(io::IO, obj::COFFImportObject)
    type = IMPORT_OBJECT_TYPE[import_type(obj)]
    print(io, "COFF import object ($(type)): $(obj.symbol) from $(obj.dll)")
end
