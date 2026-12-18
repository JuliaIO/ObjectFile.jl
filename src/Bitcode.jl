export isbitcode

# LLVM bitcode starts with `BC` 0xC0DE, or with the magic of the wrapper header that
# Darwin puts around it (0x0B17C0DE, little-endian)
const BITCODE_MAGIC = UInt8[0x42, 0x43, 0xc0, 0xde]
const BITCODE_WRAPPER_MAGIC = UInt8[0xde, 0xc0, 0x17, 0x0b]

"""
    isbitcode(io::IO)
    isbitcode(path::AbstractString)

Returns `true` if `io` holds LLVM bitcode at its current position, as compilers emit
for link-time optimization (e.g. `clang -flto`), either raw or in Darwin's wrapper.
Bitcode is not an object file: `readmeta()` throws a `MagicMismatch` on it.  `io` is
left at the same position.
"""
function isbitcode(io::IO)
    pos = position(io)
    try
        magic = read(io, 4)
        return magic == BITCODE_MAGIC || magic == BITCODE_WRAPPER_MAGIC
    finally
        seek(io, pos)
    end
end
isbitcode(path::AbstractString) = open(isbitcode, path)
