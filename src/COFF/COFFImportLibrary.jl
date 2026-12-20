export COFFImport, COFFImports, import_dlls, isimportlibrary

"""
    COFFImport

A symbol that an import library imports from a DLL, as read from either kind of
import object (see `COFFImports()`):

 - `symbol`: the symbol, as the linker knows it (e.g. `foo`, or `_foo@4` on i686)
 - `dll`: the name of the DLL that exports it
 - `name`: the name it is looked up by in the DLL, or `nothing` if it is looked up
   by ordinal
 - `ordinal_or_hint`: the ordinal it is looked up by, or else a hint at the index
   of `name` among the names the DLL exports
 - `type`: what kind of symbol it is, one of the `IMPORT_OBJECT_TYPE`s
   (`IMPORT_OBJECT_CODE`, `IMPORT_OBJECT_DATA` or `IMPORT_OBJECT_CONST`).  GNU
   `dlltool` does not record which symbols are constants, so they are read as code.
 - `machine`: the machine it is for, one of the `IMAGE_FILE_MACHINE`s, e.g. to tell
   ARM64EC from ARM64
"""
struct COFFImport
    symbol::String
    dll::String
    name::Union{Nothing,String}
    ordinal_or_hint::UInt16
    type::UInt16
    machine::UInt16
end

function COFFImport(obj::COFFImportObject)
    return COFFImport(obj.symbol, obj.dll, import_name(obj), header(obj).OrdinalOrHint,
                      import_type(obj), header(obj).Machine)
end

import_type(imp::COFFImport) = imp.type

"""
    import_type_string(imp::COFFImport)

Return the name of the kind of symbol `imp` imports, e.g. `"CODE"`.
"""
import_type_string(imp::COFFImport) = import_type_string(import_type(imp))

"""
    import_name(imp::COFFImport)

Return the name that `imp`'s symbol is looked up by in the DLL, or `nothing` if it
is looked up by ordinal (`imp.ordinal_or_hint`).
"""
import_name(imp::COFFImport) = imp.name

function show(io::IO, imp::COFFImport)
    by = imp.name === nothing ? "@$(imp.ordinal_or_hint)" : imp.name
    print(io, "COFF import ($(import_type_string(imp))): $(imp.symbol) from $(imp.dll) as $(by)")
end


# Import libraries made by GNU `dlltool` (and by GNU `ld --out-implib`) hold regular
# COFF objects in place of short import objects, which build the import table of the
# image they are linked into out of its parts (`.idata$N` sections):
#
#  - one object holds the import descriptor of the DLL (`.idata$2`), whose `Name` is
#    the RVA of the DLL's name, defined by another object
#  - one object per symbol holds the symbol's import lookup table entry (`.idata$4`),
#    which is the RVA of its hint and name (`.idata$6`) or its ordinal, its import
#    address table entry (`.idata$5`, as `__imp_<symbol>`), and the RVA of the import
#    descriptor (`.idata$7`), which ties it to its DLL
#
# Each of these RVAs is a relocation, which is followed here as a linker would.
#
# Libraries for delay-loading (`dlltool --output-delaylib`) are alike, but their import
# descriptor is a `__DELAY_IMPORT_DESCRIPTOR_*` symbol, and the objects of functions
# are tied to it by calling a helper that its object defines, rather than by `.idata$7`.

# What the symbol for the address of an imported symbol starts with
const IMP_PREFIX = "__imp_"

# The global symbols that `oh` defines in one of its sections
function global_definitions(oh::COFFHandle)
    return [sym for sym in Symbols(oh) if
            deref(sym).StorageClass == IMAGE_SYM_CLASS_EXTERNAL && deref(sym).SectionNumber > 0]
end

# The relocation of the RVA at `offset` within the section `s`, if any
function rva_relocation_at(s::COFFSectionRef, offset::Integer)
    for r in COFFRelocations(s)
        if relocation_offset(r) == section_offset(s) + offset && is_rva_relocation(r)
            return r
        end
    end
    return nothing
end

# The symbol that `r` refers to, as defined by its own object or else by `defs`
function relocation_target(r::COFFRelocationRef, defs)
    sym = relocation_symbol(r)
    if isundef(sym)
        name = symbol_name(sym)
        sym = get(defs, name, nothing)
        if sym === nothing
            throw(ArgumentError("Import library does not define $(repr(name))"))
        end
    end
    return sym
end

# Seek to the location that the RVA relocation `r` points to (its target, plus the
# addend that `r` patches), returning the object that holds it
function seek_relocation_target(r::COFFRelocationRef, defs)
    oh = handle(r)
    seek(oh, relocation_offset(r))
    addend = read(oh, UInt32)
    sym = relocation_target(r, defs)
    target = handle(sym)
    seek(target, symbol_offset(sym) + addend)
    return target
end

# The offset of `Name` within an import descriptor, and a delay import descriptor
const IMPORT_DESCRIPTOR_NAME_OFFSET = fieldoffset(COFFImageImportDescriptor, 4)
const DELAY_IMPORT_DESCRIPTOR_NAME_OFFSET = 4

# The section and offset of the `Name` of the import descriptor of `oh`, if it holds one
function descriptor_name_location(oh::COFFHandle)
    for sym in global_definitions(oh)
        if startswith(symbol_name(sym), "__DELAY_IMPORT_DESCRIPTOR_")
            return symbol_section(sym), symbol_value(sym) + DELAY_IMPORT_DESCRIPTOR_NAME_OFFSET
        end
    end
    idata2 = findfirst(Sections(oh), ".idata\$2")
    if idata2 === nothing || section_size(idata2) == 0
        return nothing
    end
    return idata2, IMPORT_DESCRIPTOR_NAME_OFFSET
end

# The DLL named by the import descriptor of `oh`, if it holds one
function descriptor_dll(oh::COFFHandle, defs)
    location = descriptor_name_location(oh)
    if location === nothing
        return nothing
    end
    r = rva_relocation_at(location...)
    if r === nothing
        throw(ArgumentError("Import descriptor does not name its DLL"))
    end
    return readuntil(seek_relocation_target(r, defs), '\0')
end

# The import of the object `oh`, if it holds one, given the DLL named by each import
# descriptor, keyed by the symbols that the descriptor's object defines
function long_format_import(oh::COFFHandle, defs, dll_by_symbol)
    # It defines `__imp_<symbol>`, and `<symbol>` too if it is a function
    symbol = nothing
    type = IMPORT_OBJECT_DATA
    for sym in global_definitions(oh)
        name = symbol_name(sym)
        if startswith(name, IMP_PREFIX)
            symbol = name[length(IMP_PREFIX)+1:end]
        elseif (deref(symbol_section(sym)).Characteristics & IMAGE_SCN_CNT_CODE) != 0
            type = IMPORT_OBJECT_CODE
        end
    end
    idata4 = findfirst(Sections(oh), ".idata\$4")
    idata7 = findfirst(Sections(oh), ".idata\$7")
    if symbol === nothing || idata4 === nothing || idata7 === nothing
        return nothing
    end

    # Its DLL is that of the import descriptor that `.idata$7` points to, or (for
    # delay-loading) whose object defines another symbol that it refers to
    r = rva_relocation_at(idata7, 0)
    refs = r === nothing ? filter(isundef, collect(Symbols(oh))) : [relocation_symbol(r)]
    idx = findfirst(sym -> haskey(dll_by_symbol, symbol_name(sym)), refs)
    if idx === nothing
        throw(ArgumentError("Import of $(repr(symbol)) does not refer to an import descriptor"))
    end
    dll = dll_by_symbol[symbol_name(refs[idx])]

    # Its lookup table entry points at its hint and name, or else holds its ordinal
    r = rva_relocation_at(idata4, 0)
    if r !== nothing
        target = seek_relocation_target(r, defs)
        hint = read(target, UInt16)
        return COFFImport(symbol, dll, readuntil(target, '\0'), hint, type, header(oh).Machine)
    end
    seek(oh, section_offset(idata4))
    entry = is64bit(oh) ? read(oh, UInt64) : UInt64(read(oh, UInt32))
    ordinal_flag = is64bit(oh) ? (UInt64(1) << 63) : (UInt64(1) << 31)
    if (entry & ordinal_flag) == 0
        throw(ArgumentError("Import of $(repr(symbol)) has neither a name nor an ordinal"))
    end
    return COFFImport(symbol, dll, nothing, UInt16(entry & 0xffff), type, header(oh).Machine)
end

# The imports under another name (`alias == foo` in a `.def` file) of those in `imps`.
# LLVM makes each an object with `__imp_<alias>` as a weak external for `__imp_<symbol>`.
function alias_imports(objects, imps)
    targets = Pair{String,String}[]
    for oh in objects, sym in Symbols(oh)
        if isweak(sym) && startswith(symbol_name(sym), IMP_PREFIX)
            target = symbol_name(weak_default(sym))
            if startswith(target, IMP_PREFIX)
                push!(targets, symbol_name(sym)[length(IMP_PREFIX)+1:end] => target[length(IMP_PREFIX)+1:end])
            end
        end
    end

    by_symbol = Dict(imp.symbol => imp for imp in imps)
    aliases = COFFImport[]
    for (alias, target) in targets
        imp = get(by_symbol, target, nothing)
        if imp !== nothing
            push!(aliases, COFFImport(alias, imp.dll, imp.name, imp.ordinal_or_hint, imp.type, imp.machine))
        end
    end
    return aliases
end

# The COFF objects and short import objects among the members of `ah`
function coff_members(ah::ArchiveHandle)
    objects = COFFHandle[]
    shorts = COFFImportObject[]
    # (the members of thin archives are stored elsewhere, and are never import objects)
    if isthin(ah)
        return objects, shorts
    end
    for member in ah
        if isimportobject(ah, member)
            push!(shorts, readmeta(ah, member, COFFImportObject))
            continue
        end
        ohs = try
            readmeta(ah, member)
        catch e
            isa(e, MagicMismatch) || rethrow()
            continue
        end
        for oh in ohs
            if oh isa COFFHandle && isrelocatable(oh)
                push!(objects, oh)
            end
        end
    end
    return objects, shorts
end

# The imports of the import library `ah`, and the DLLs that it imports from
function read_import_library(ah::ArchiveHandle)
    objects, shorts = coff_members(ah)
    imps = COFFImport[COFFImport(obj) for obj in shorts]
    dlls = Set{String}(obj.dll for obj in shorts)

    defs = Dict{String,COFFSymbolRef}()
    for oh in objects, sym in global_definitions(oh)
        get!(defs, symbol_name(sym), sym)
    end

    dll_by_symbol = Dict{String,String}()
    for oh in objects
        dll = descriptor_dll(oh, defs)
        if dll !== nothing
            push!(dlls, dll)
            for sym in global_definitions(oh)
                dll_by_symbol[symbol_name(sym)] = dll
            end
        end
    end
    for oh in objects
        imp = long_format_import(oh, defs, dll_by_symbol)
        if imp !== nothing
            push!(imps, imp)
        end
    end
    append!(imps, alias_imports(objects, imps))
    return imps, sort!(collect(dlls))
end

"""
    COFFImports(ah::ArchiveHandle)

Read the symbols that the import library `ah` (e.g. `libfoo.dll.a` or `foo.lib`)
imports from DLLs, returning them as an array of `COFFImport`s.

Import libraries hold an import object per symbol, of either of two kinds: short
import objects (see `COFFImportObject`), as made by MSVC and LLVM, or regular COFF
objects that build the import table of the image they are linked into, as made by
GNU `dlltool` and `ld`.  Other members are not imports; an archive that is not an
import library imports nothing.
"""
COFFImports(ah::ArchiveHandle) = first(read_import_library(ah))

"""
    import_dlls(ah::ArchiveHandle)

Return the (sorted) names of the DLLs that the import library `ah` imports from:
the names that are recorded when linking against it.
"""
import_dlls(ah::ArchiveHandle) = last(read_import_library(ah))

"""
    isimportlibrary(ah::ArchiveHandle)

Returns `true` if `ah` is an import library, i.e. it holds any imports from a DLL.
It may hold regular object files too, which are linked statically.
"""
function isimportlibrary(ah::ArchiveHandle)
    objects, shorts = coff_members(ah)
    return !isempty(shorts) || any(oh -> descriptor_name_location(oh) !== nothing, objects)
end
