export COFFImageImport

"""
    COFFImageImport

Something that an image (a DLL or executable) imports from the DLL named `dll`,
where it is looked up by `name`, or by ordinal if `name` is `nothing`.
`ordinal_or_hint` is that ordinal, or else a hint at the index of `name` among the
names the DLL exports.
"""
struct COFFImageImport
    dll::String
    name::Union{Nothing,String}
    ordinal_or_hint::UInt16
end

"""
    import_name(imp::COFFImageImport)

Return the name that `imp` is looked up by in the DLL, or `nothing` if it is looked
up by ordinal (`imp.ordinal_or_hint`).
"""
import_name(imp::COFFImageImport) = imp.name

"""
    COFFImports(oh::COFFHandle)

Read what the image `oh` imports from DLLs, returning it as an array of
`COFFImageImport`s, grouped by DLL.  This includes imports from DLLs that are loaded
on first use (`/delayload`).
"""
function COFFImports(oh::COFFHandle)
    imps = COFFImageImport[]
    for table in vcat(import_tables(oh), delay_import_tables(oh))
        append!(imps, read_import_table(oh, table))
    end
    return imps
end

function read_import_table(oh::COFFHandle, table::COFFImportTable)
    # The entries are the size of an address, and end with an empty one
    T = is64bit(oh) ? UInt64 : UInt32
    entries = T[]
    seek(oh, rva_offset(oh, table.lookup_rva))
    while true
        entry = read(oh, T)
        entry == 0 && break
        push!(entries, entry)
    end

    # Each holds an ordinal, if its top bit is set, or else locates a hint and name
    ordinal_flag = T(1) << (8 * sizeof(T) - 1)
    return map(entries) do entry
        if (entry & ordinal_flag) != 0
            return COFFImageImport(table.dll, nothing, UInt16(entry & 0xffff))
        end
        seek(oh, rva_offset(oh, entry - table.base))
        hint = read(oh, UInt16)
        return COFFImageImport(table.dll, readuntil(oh, '\0'), hint)
    end
end

function show(io::IO, imp::COFFImageImport)
    by = imp.name === nothing ? "@$(imp.ordinal_or_hint)" : imp.name
    print(io, "COFF image import: $(by) from $(imp.dll)")
end
