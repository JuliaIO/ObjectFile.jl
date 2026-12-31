export COFFDynamicLinks, COFFDynamicLink, COFFRPath

struct COFFDynamicLink{H <: COFFHandle} <: DynamicLink{H}
    path::String
end
path(dl::COFFDynamicLink) = dl.path


@io struct COFFImageImportDescriptor
    Characteristics::UInt32
    TimeDateStamp::UInt32
    ForwarderChain::UInt32
    Name::UInt32
    FirstThunk::UInt32
end

@io struct COFFDelayImportDescriptor
    Attributes::UInt32
    Name::UInt32
    ModuleHandle::UInt32
    DelayImportAddressTable::UInt32
    DelayImportNameTable::UInt32
    BoundDelayImportTable::UInt32
    UnloadDelayImportTable::UInt32
    TimeDateStamp::UInt32
end

struct COFFDynamicLinks{H <: COFFHandle} <: DynamicLinks{H}
    handle::H
    links::Vector
end

# What an image imports from a DLL: the name of the DLL, and its import lookup table,
# at the RVA `lookup_rva`.  `base` is what the addresses in that table are relative to.
struct COFFImportTable
    dll::String
    lookup_rva::UInt32
    base::UInt32
end

# The imports from the DLLs that are loaded along with the image `oh`
function import_tables(oh::COFFHandle)
    # Object files, and images that import nothing, have no import table
    import_table = data_directory(oh, :ImportTable)
    if import_table === nothing
        return COFFImportTable[]
    end

    # We'll load in all the ImageImportDescriptors we can
    iids = COFFImageImportDescriptor[]

    # Read in ImageImportDescriptors until it's all NULL
    seek(oh, rva_offset(oh, import_table.VirtualAddress))
    while true
        iid = unpack(oh, COFFImageImportDescriptor)
        if iid.Name == 0 && iid.FirstThunk == 0 && iid.Characteristics == 0 && iid.ForwarderChain == 0 && iid.TimeDateStamp == 0
            break
        else
            push!(iids, iid)
        end
    end

    # Now, jump around and get all the strings.  (Some old linkers write no lookup
    # table, only the address table, which has the same contents until it is loaded)
    return [COFFImportTable(rva_string(oh, iid.Name),
                            iid.Characteristics == 0 ? iid.FirstThunk : iid.Characteristics, 0)
            for iid in iids]
end

# The imports from the DLLs that `oh` loads once it first calls into them (`/delayload`)
function delay_import_tables(oh::COFFHandle)
    delay_import_table = data_directory(oh, :DelayImportDescriptor)
    if delay_import_table === nothing
        return COFFImportTable[]
    end

    dids = COFFDelayImportDescriptor[]
    seek(oh, rva_offset(oh, delay_import_table.VirtualAddress))
    while true
        did = unpack(oh, COFFDelayImportDescriptor)
        if did.Name == 0
            break
        end
        push!(dids, did)
    end

    return map(dids) do did
        # Descriptors made by old linkers (before VC7) hold addresses, not RVAs
        is_rva = (did.Attributes & 0x1) != 0
        base = is_rva ? UInt32(0) : UInt32(oh.opt_header.windows.ImageBase)
        COFFImportTable(rva_string(oh, did.Name - base), did.DelayImportNameTable - base, base)
    end
end

function COFFDynamicLinks(oh::H) where {H <: COFFHandle}
    tables = vcat(import_tables(oh), delay_import_tables(oh))
    return COFFDynamicLinks(oh, [COFFDynamicLink{H}(table.dll) for table in tables])
end
DynamicLinks(oh::COFFHandle) = COFFDynamicLinks(oh)

handle(dls::COFFDynamicLinks) = dls.handle
lastindex(dls::COFFDynamicLinks) = lastindex(dls.links)
getindex(dls::COFFDynamicLinks, idx) = getindex(dls.links, idx)


"""
    COFFRPath

COFF RPath object; note that while COFF files do not have an RPath within them,
they _do_ seach the same directory as the loading binary (e.g. the `\$ORIGIN`).
We use `COFFRPath` to effect this, although strictly speaking there is no such
thing as a "COFF RPath".
"""
struct COFFRPath{H <: COFFHandle} <: RPath{H}
    handle::H
end

RPath(oh::COFFHandle) = COFFRPath(oh)
handle(crp::COFFRPath) = crp.handle
rpaths(crp::COFFRPath) = String[]

# COFF files don't have an RPath, but they _do_ always search the $ORIGIN
function canonical_rpaths(crp::COFFRPath)
    return [abspath(dirname(path(handle(crp))) * "/")]
end
