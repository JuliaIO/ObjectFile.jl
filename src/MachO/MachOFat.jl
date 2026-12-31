export MachOFatArch, MachOFatHeader, FatMachOHandle, FatMachOSlice, FatMachOSlices

import ObjectFile: isbitcode
import ObjectFile.Archive: AR_MAGIC, read_archive

abstract type MachOFatArchitecture end

@io struct MachOFatArch32 <: MachOFatArchitecture
    cputype::UInt32
    cpusubtype::UInt32
    offset::UInt32
    size::UInt32
    align::UInt32
end

@io struct MachOFatArch64 <: MachOFatArchitecture
    cputype::UInt32
    cpusubtype::UInt32
    offset::UInt64
    size::UInt64
    align::UInt32
    reserved::UInt32
end

struct MachOFatHeader{H <: ObjectHandle} <: MachOHeader{H}
    magic::UInt32
    archs::Vector{MachOFatArchitecture}
end

function StructIO.unpack(io::IO, T::Type{<:MachOFatHeader}, endian::Symbol)
    magic = read(io, UInt32)
    nfats = unpack(io, UInt32, endian)
    archtyp = macho_is64bit(magic) ? MachOFatArch64 : MachOFatArch32
    archs = Vector{archtyp}(undef, nfats)
    for i = 1:nfats
        archs[i] = unpack(io, archtyp, endian)
    end
    T(magic, archs)
end

function show(io::IO, header::MachOFatHeader)
    println(io, "MachOFatHeader Header")
    println(io, "  architectures: $(length(header.archs))")
end

struct FatMachOHandle{T <: IO} <: AbstractMachOHandle{T}
    # Backing IO and start point within the IOStream of this MachO object
    io::T
    start::Int64

    # The parsed-out header of the MachO object
    header::MachOFatHeader

    # The path of the file this was created with, if it exists
    path::String
end

function readmeta(io::IO,::Type{FatMachOHandle})
    start = position(io)
    header_type, endianness = readmeta(io, AbstractMachOHandle)
    (header_type <: MachOFatHeader) || throw(MagicMismatch("Binary is not fat"))

    # Unpack the header
    header = unpack(io, header_type, endianness)
    return FatMachOHandle(io, Int64(start), header, path(io))
end

# Iteration (over the Mach-O slices; `FatMachOSlices()` to iterate all slices)
keys(h::FatMachOHandle) = 1:length(h)
iterate(h::FatMachOHandle, idx=1) = idx > length(h) ? nothing : (h[idx], idx+1)
lastindex(h::FatMachOHandle) = lastindex(h.header.archs)
length(h::FatMachOHandle) = length(h.header.archs)
eltype(::Type{<:FatMachOHandle}) = MachOHandle
getindex(h::FatMachOHandle, idx) = only(readmeta(FatMachOSlice(h, idx, h.header.archs[idx]), MachOHandle))

"""
    FatMachOSlice

A slice of a universal (fat) file: the part of it built for one platform, as
listed in its header.  A slice holds a Mach-O file, or (in universal static
libraries) a static archive, or (as built for link-time optimization) LLVM bitcode,
see `isbitcode()`.  `arch` is the slice's entry in the header (`fat_arch`), which has
its `cpusubtype`, e.g. to tell arm64e from arm64.  See `FatMachOSlices()`.
"""
struct FatMachOSlice{H <: FatMachOHandle}
    handle::H
    index::Int
    arch::MachOFatArchitecture
end

handle(s::FatMachOSlice) = s.handle

"""
    FatMachOSlices(fh::FatMachOHandle)

Return the slices of the universal (fat) file `fh` as an array of `FatMachOSlice`s,
in the order of its header.  Read a slice's contents with `readmeta(slice)`, or with
`readmeta(slice, T)` to require a `MachOHandle` or an `ArchiveHandle`.

Iterating `fh` itself (or indexing it) reads each slice as a `MachOHandle`.
"""
FatMachOSlices(fh::FatMachOHandle) = [FatMachOSlice(fh, idx, arch) for (idx, arch) in enumerate(fh.header.archs)]

"""
    Platform(s::FatMachOSlice)

Return the platform of the slice `s`, as its header entry gives it.
"""
function Platform(s::FatMachOSlice)
    arch = macho_cpu_to_arch(s.arch.cputype)
    if arch === nothing
        throw(ArgumentError("Slice $(s.index) has CPU type $(repr(s.arch.cputype)), which has no platform"))
    end
    return Platform(arch, "macos")
end

# The handle's IO, at the start of the slice's contents
function slice_io(s::FatMachOSlice)
    fh = handle(s)
    seek(fh.io, fh.start + s.arch.offset)
    return fh.io
end

function readmeta(s::FatMachOSlice, ::Type{MachOHandle})
    io = slice_io(s)
    if peek_bytes(io, length(AR_MAGIC)) == AR_MAGIC
        throw(MagicMismatch("Slice $(s.index) is a static archive, read it with `readmeta(FatMachOSlices(fh)[$(s.index)])`"))
    end
    return readmeta(io, MachOHandle)
end

function readmeta(s::FatMachOSlice, ::Type{ArchiveHandle})
    io = slice_io(s)
    start = position(io)
    return read_archive(io, start, start + s.arch.size)
end

"""
    readmeta(s::FatMachOSlice)

Read the contents of the slice `s` of a universal (fat) file, as `readmeta(io, T)`
would: an array of one `MachOHandle`, or an `ArchiveHandle` for a slice of a universal
static library.  Unlike `readmeta(io)`, this reads static archives too.
"""
function readmeta(s::FatMachOSlice)
    for T in (MachOHandle, ArchiveHandle)
        try
            return readmeta(s, T)
        catch e
            isa(e, MagicMismatch) || isa(e, EOFError) || rethrow()
        end
    end
    throw(MagicMismatch("Slice $(s.index) is neither a Mach-O file nor a static archive"))
end

"""
    read(s::FatMachOSlice)

Read the contents of the slice `s`, returning a `Vector{UInt8}`.
"""
read(s::FatMachOSlice) = read(slice_io(s), s.arch.size)

"""
    isbitcode(s::FatMachOSlice)

Returns `true` if the slice `s` is LLVM bitcode, rather than a Mach-O file or a
static archive.
"""
isbitcode(s::FatMachOSlice) = isbitcode(slice_io(s))

# The first `n` bytes at the position of `io`, which is left where it was
function peek_bytes(io::IO, n::Integer)
    start = position(io)
    data = read(io, n)
    seek(io, start)
    return data
end

function show(io::IO, s::FatMachOSlice)
    arch = something(macho_cpu_to_arch(s.arch.cputype), "CPU type $(repr(s.arch.cputype))")
    print(io, "MachO Fat Slice $(s.index) ($(arch), $(s.arch.size) bytes)")
end

function show(io::IO, oh::FatMachOHandle)
    print(io, "$(format_string(typeof(oh))) Fat Handle")
end
