export COFFImportHeader, COFFImportObject, import_type, import_type_string,
       import_name_type, import_name, isimportobject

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

import_type(header::COFFImportHeader) = header.Flags & 0x3
import_name_type(header::COFFImportHeader) = (header.Flags >> 2) & 0x7

# Other objects share the signature, but have a nonzero version
function isimportobject(header::COFFImportHeader)
    return header.Sig1 == IMAGE_FILE_MACHINE_UNKNOWN && header.Sig2 == 0xffff && header.Version == 0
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
    # The name the DLL exports it as, with `IMPORT_OBJECT_NAME_EXPORTAS`
    exportas::Union{Nothing,String}
end

header(obj::COFFImportObject) = obj.header

"""
    import_type(obj::COFFImportObject)

What kind of symbol `obj` imports: `IMPORT_OBJECT_CODE`, `IMPORT_OBJECT_DATA` or
`IMPORT_OBJECT_CONST`.
"""
import_type(obj::COFFImportObject) = import_type(header(obj))

"""
    import_type_string(obj::COFFImportObject)

Return the name of the kind of symbol `obj` imports, e.g. `"CODE"`.
"""
import_type_string(obj::COFFImportObject) = import_type_string(import_type(obj))
function import_type_string(type::Integer)
    if haskey(IMPORT_OBJECT_TYPE, type)
        return IMPORT_OBJECT_TYPE[type]
    end
    return string("Unknown Import Type (0x", string(type, base=16), ")")
end

"""
    import_name_type(obj::COFFImportObject)

How `obj`'s symbol is looked up in the DLL, one of the `IMPORT_OBJECT_NAME_TYPE`s
(e.g. `IMPORT_OBJECT_ORDINAL`, `IMPORT_OBJECT_NAME`).
"""
import_name_type(obj::COFFImportObject) = import_name_type(header(obj))

"""
    import_name(obj::COFFImportObject)

Return the name that `obj`'s symbol is looked up by in the DLL, or `nothing` if it
is looked up by ordinal (`header(obj).OrdinalOrHint`).  The name follows from the
symbol, as `import_name_type(obj)` says, e.g. `_foo@4` may be imported as `foo`.
"""
function import_name(obj::COFFImportObject)
    name_type = import_name_type(obj)
    if name_type == IMPORT_OBJECT_ORDINAL
        return nothing
    elseif name_type == IMPORT_OBJECT_NAME
        return obj.symbol
    elseif name_type == IMPORT_OBJECT_NAME_EXPORTAS
        return obj.exportas
    end

    # Strip one `?`, `@` or `_` prefix, and for `UNDECORATE` the `@` suffix too
    name = obj.symbol
    if !isempty(name) && name[1] in ('?', '@', '_')
        name = name[2:end]
    end
    if name_type == IMPORT_OBJECT_NAME_UNDECORATE
        name = String(first(split(name, '@')))
    elseif name_type != IMPORT_OBJECT_NAME_NO_PREFIX
        throw(ArgumentError("Unknown import name type $(name_type)"))
    end
    return name
end

"""
    readmeta(io::IO, ::Type{COFFImportObject})

Read a short import object out of `io`.  Throws a `MagicMismatch` if `io` holds
anything else, including the other objects that share its signature (`/bigobj`
objects, and objects built for link-time code generation).
"""
function readmeta(io::IO, ::Type{COFFImportObject})
    header = unpack(io, COFFImportHeader)
    if !isimportobject(header)
        throw(MagicMismatch("Signature ($(header.Sig1), $(header.Sig2)) and version $(header.Version) are not those of a COFF import object"))
    end

    # The symbol's name, then the DLL's name, each NUL-terminated (then, with
    # `IMPORT_OBJECT_NAME_EXPORTAS`, the name the DLL exports the symbol as)
    names = split(String(read(io, header.SizeOfData)), '\0')
    if length(names) < 3
        throw(ArgumentError("COFF import object is missing the name of its symbol or DLL"))
    end
    exportas = nothing
    if import_name_type(header) == IMPORT_OBJECT_NAME_EXPORTAS
        if length(names) < 4
            throw(ArgumentError("COFF import object is missing the name it is exported as"))
        end
        exportas = String(names[3])
    end
    return COFFImportObject(header, names[1], names[2], exportas)
end

"""
    isimportobject(io::IO)

Returns `true` if `io` holds a short import object (see `COFFImportObject`) at its
current position.  `io` is left at the same position.
"""
function isimportobject(io::IO)
    pos = position(io)
    try
        return isimportobject(unpack(io, COFFImportHeader))
    catch e
        isa(e, EOFError) || rethrow()
        return false
    finally
        seek(io, pos)
    end
end

"""
    isimportobject(ah::ArchiveHandle, member::ArchiveMember)

Returns `true` if `member` of the archive `ah` is a short import object (see
`COFFImportObject`), as import libraries hold in place of object files.
"""
function isimportobject(ah::ArchiveHandle, member::ArchiveMember)
    seek_member(ah, member)
    return isimportobject(ah.io)
end

function show(io::IO, obj::COFFImportObject)
    print(io, "COFF import object ($(import_type_string(obj))): $(obj.symbol) from $(obj.dll)")
end
