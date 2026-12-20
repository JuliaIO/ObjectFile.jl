export COFFRelocation, COFFRelocationRef, COFFRelocations, relocation_offset,
       relocation_type, relocation_type_string, relocation_symbol

"""
    COFFRelocation

A COFF relocation (`IMAGE_RELOCATION`) as stored in an object file, which patches
the location `VirtualAddress` with (the address of) the symbol at index
`SymbolTableIndex` of the symbol table.  How it is patched depends on its
machine-specific `Type`.  Any addend is stored at the patched location itself.
"""
@io struct COFFRelocation{H <: COFFHandle}
    VirtualAddress::UInt32
    SymbolTableIndex::UInt32
    Type::UInt16
end align_packed

"""
    COFFRelocationRef

Contains a `COFFRelocation`, and a reference to the section it applies to.
"""
struct COFFRelocationRef{H <: COFFHandle}
    section::COFFSectionRef{H}
    entry::COFFRelocation{H}
end

deref(r::COFFRelocationRef) = r.entry
Section(r::COFFRelocationRef) = r.section
handle(r::COFFRelocationRef) = handle(Section(r))

"""
    COFFRelocations(s::COFFSectionRef)

Read the relocations that apply to the section `s`, returning them as an array of
`COFFRelocationRef`s.  Only object files have relocations.
"""
function COFFRelocations(s::COFFSectionRef{H}) where {H <: COFFHandle}
    oh = handle(s)
    sec = deref(s)
    count = Int(sec.NumberOfRelocations)
    if count == 0
        return COFFRelocationRef{H}[]
    end

    seek(oh, sec.PointerToRelocations)
    if (sec.Characteristics & IMAGE_SCN_LNK_NRELOC_OVFL) != 0 && count == typemax(UInt16)
        count = Int(unpack(oh, COFFRelocation{H}).VirtualAddress) - 1
    end
    return [COFFRelocationRef{H}(s, unpack(oh, COFFRelocation{H})) for _ in 1:count]
end

"""
    relocation_offset(r::COFFRelocationRef)

Return the offset into the file of the location patched by `r`.
"""
function relocation_offset(r::COFFRelocationRef)
    s = Section(r)
    return deref(r).VirtualAddress - section_address(s) + section_offset(s)
end

"""
    relocation_type(r::COFFRelocation)

Return the machine-specific type of `r`, e.g. `IMAGE_REL_AMD64_ADDR32NB`.
"""
relocation_type(r::COFFRelocation) = r.Type
@derefmethod relocation_type(r::COFFRelocationRef)

"""
    relocation_type_string(r::COFFRelocationRef)

Return the name of the machine-specific type of `r`, e.g. `"ADDR32NB"`.
"""
function relocation_type_string(r::COFFRelocationRef)
    types = get(MachineRelocationMap, header(handle(r)).Machine, Dict{UInt32,String}())
    r_type = relocation_type(r)
    if haskey(types, r_type)
        return types[r_type]
    end
    return string("Unknown Relocation Type (0x", string(r_type, base=16), ")")
end

"""
    relocation_symbol(r::COFFRelocationRef, syms = Symbols(handle(r)))

Return the symbol that `r` refers to.  Pass `syms` to avoid scanning the symbol
table for each relocation.
"""
function relocation_symbol(r::COFFRelocationRef, syms::COFFSymbols = Symbols(handle(r)))
    return symbol_by_number(syms, deref(r).SymbolTableIndex + 1)
end

# A relocation of one of these types patches its location with the 32-bit RVA of
# its target, plus the addend found there
is_rva_relocation(r::COFFRelocationRef) = relocation_type_string(r) in ("ADDR32NB", "DIR32NB")

function show(io::IO, r::COFFRelocationRef)
    print(io, "COFF Relocation ($(relocation_type_string(r))) at 0x$(string(relocation_offset(r), base=16))")
end
