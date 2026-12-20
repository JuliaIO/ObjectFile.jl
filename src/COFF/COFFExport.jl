export COFFExportDirectory, COFFExport, COFFExports, dll_name

"""
    COFFExportDirectory

The export directory (`IMAGE_EXPORT_DIRECTORY`) of an image, which names the DLL
and lists what it exports: an address per ordinal (`AddressOfFunctions`), and the
names of some of them (`AddressOfNames`, with their ordinals, less `Base`, in
`AddressOfNameOrdinals`).
"""
@io struct COFFExportDirectory
    Characteristics::UInt32
    TimeDateStamp::UInt32
    MajorVersion::UInt16
    MinorVersion::UInt16
    Name::UInt32
    Base::UInt32
    NumberOfFunctions::UInt32
    NumberOfNames::UInt32
    AddressOfFunctions::UInt32
    AddressOfNames::UInt32
    AddressOfNameOrdinals::UInt32
end

"""
    COFFExport

Something that a DLL exports, under `name` (`nothing` if it is only exported by
`ordinal`).  It is either at the RVA `rva` of the DLL, or forwarded to the export
of another DLL named by `forwarder` (e.g. `"KERNEL32.GetTickCount"`), in which case
`rva` locates that string.
"""
struct COFFExport
    name::Union{Nothing,String}
    ordinal::UInt32
    rva::UInt32
    forwarder::Union{Nothing,String}
end

function export_directory(oh::COFFHandle)
    dir = data_directory(oh, :ExportTable)
    if dir === nothing
        return nothing
    end
    seek(oh, rva_offset(oh, dir.VirtualAddress))
    return unpack(oh, COFFExportDirectory)
end

"""
    dll_name(oh::COFFHandle)

Return the name that the DLL `oh` records for itself in its export directory, or
`nothing` if it has no export directory.  Linking against a DLL (or an import
library made from it) records this name, which is the name of the file that is
then looked for when loading, whatever the name of the file `oh` came from.
"""
function dll_name(oh::COFFHandle)
    ed = export_directory(oh)
    return ed === nothing ? nothing : rva_string(oh, ed.Name)
end

"""
    COFFExports(oh::COFFHandle)

Read what the image `oh` exports, returning it as an array of `COFFExport`s sorted
by ordinal, then name.
An export with several names is listed once per name.
"""
function COFFExports(oh::COFFHandle)
    dir = data_directory(oh, :ExportTable)
    ed = export_directory(oh)
    if ed === nothing
        return COFFExport[]
    end

    seek(oh, rva_offset(oh, ed.AddressOfFunctions))
    addresses = [read(oh, UInt32) for _ in 1:ed.NumberOfFunctions]
    name_rvas, name_indices = UInt32[], UInt16[]
    if ed.NumberOfNames > 0
        seek(oh, rva_offset(oh, ed.AddressOfNames))
        name_rvas = [read(oh, UInt32) for _ in 1:ed.NumberOfNames]
        seek(oh, rva_offset(oh, ed.AddressOfNameOrdinals))
        name_indices = [read(oh, UInt16) for _ in 1:ed.NumberOfNames]
    end

    # An address within the export directory locates the name of a forwarder instead
    function export_at(name, idx)
        rva = addresses[idx]
        forwarder = nothing
        if dir.VirtualAddress <= rva < dir.VirtualAddress + dir.Size
            forwarder = rva_string(oh, rva)
        end
        return COFFExport(name, ed.Base + idx - 1, rva, forwarder)
    end

    result = COFFExport[]
    named = falses(length(addresses))
    for (name_rva, idx) in zip(name_rvas, name_indices)
        if !(0 <= idx < length(addresses))
            throw(ArgumentError("Export name $(repr(rva_string(oh, name_rva))) has no address"))
        end
        named[idx + 1] = true
        push!(result, export_at(rva_string(oh, name_rva), idx + 1))
    end
    for idx in eachindex(addresses)
        # (unused ordinals have no address)
        if !named[idx] && addresses[idx] != 0
            push!(result, export_at(nothing, idx))
        end
    end
    return sort!(result; by = e -> (e.ordinal, something(e.name, "")))
end

function show(io::IO, e::COFFExport)
    print(io, "COFF export @$(e.ordinal) ", something(e.name, "(no name)"))
    if e.forwarder !== nothing
        print(io, " -> ", e.forwarder)
    end
end
