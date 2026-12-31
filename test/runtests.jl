using ObjectFile, Base.BinaryPlatforms
using Test

@testset "basic" begin
    # Test that an empty file is a magic mismatch
    mktempdir() do dir
        fpath = joinpath(dir, "empty")
        touch(fpath)
        @test_throws MagicMismatch readmeta(fpath) do ohs
            @test false
        end
    end
end

function check_magic_mismatch(path, HandleType)
    err = try
        readmeta(open(path, "r"), HandleType)
    catch err
        err
    end

    @test err isa MagicMismatch
    if HandleType === ELFHandle
        @test occursin(r"Magic Number 0x[a-f0-9]{8} does not match expected ELF magic number 0x7f454c46", repr(err))
    elseif HandleType === COFFHandle
        @test occursin(r"Magic Number 0x[a-f0-9]{8} does not match expected PE magic number 0x50450000", repr(err))
    elseif HandleType === MachOHandle
        @test occursin(r"Invalid Magic \(0x[a-f0-9]{8}\)\!", repr(err))
    else
        @assert false "unexpected handle type"
    end

    return nothing
end

function test_libfoo_and_fooifier(fooifier_path, libfoo_path)
    # Actually read it in
    oh_exe = only(readmeta(open(fooifier_path, "r")))
    oh_lib = only(readmeta(open(libfoo_path, "r")))

    # Tease out some information from the containing folder name
    dir_path = basename(dirname(libfoo_path))
    types = Dict(
        "linux" => ELFHandle,
        "mac" => MachOHandle,
        "win" => COFFHandle,
    )

    platform = dir_path[1:end-2]
    H = types[platform]
    bits = dir_path[end-1:end]

    platforms = Dict(
        "linux32" => Platform("i686", "linux"),
        "linux64" => Platform("x86_64", "linux"),
        "mac64" => Platform("x86_64", "macos"),
        "win32" => Platform("i686", "windows"),
        "win64" => Platform("x86_64", "windows"),
    )

    @testset "$(dir_path)" begin
        @testset "General Properties" begin
            for oh in (oh_exe, oh_lib)
                # Test that we got the right type
                @test typeof(oh) <: H

                # Test that the wrong types all error as expected
                for MismatchedType in (ELFHandle, COFFHandle, MachOHandle)
                    H === MismatchedType && continue
                    check_magic_mismatch(fooifier_path, MismatchedType)
                end

                # Test that we got the right number of bits
                @test is64bit(oh) == (bits == "64")
                @test platforms_match(Platform(oh), platforms[dir_path])

                # Everything is always little endian
                @test endianness(oh) == :LittleEndian
            end

            # None of these are .o files
            @test !isrelocatable(oh_exe)
            @test !isrelocatable(oh_lib)

            # Ensure these are the kinds of files we thought they were
            @test isexecutable(oh_exe)
            @test islibrary(oh_lib)
            @test isdynamic(oh_exe) && isdynamic(oh_lib)
        end


        @testset "Dynamic Linking" begin
            # Ensure that `dir_path` is one of the RPath entries
            rpath = RPath(oh_exe)
            can_paths = canonical_rpaths(rpath)
            @test abspath(dir_path * Base.Filesystem.path_separator) in can_paths

            # Ensure that `fooifier` is going to try to load `libfoo`:
            foo_libs = find_libraries(oh_exe)
            @test !isempty(foo_libs)
            @test abspath(libfoo_path) in values(foo_libs)
        end

        # Ensure that `foo()` is referenced in both, defined in `libfoo`, and
        # not defined in `fooifier`.  Also ensure that `_main` is defined in
        # `fooifier` and is not present in `libfoo`.
        @testset "Symbols" begin
            syms_exe = collect(Symbols(oh_exe))
            syms_lib = collect(Symbols(oh_lib))

            syms_names_exe = symbol_name.(syms_exe)
            syms_names_lib = symbol_name.(syms_lib)

            # ELF stores the symbol name as "foo", MachO stores it as "_foo"
            foo_sym_name = mangle_symbol_name(oh_exe, "foo")
            main_sym_name = mangle_symbol_name(oh_exe, "main")

            @test foo_sym_name in syms_names_exe
            @test foo_sym_name in syms_names_lib
            @test main_sym_name in syms_names_exe
            @test !(main_sym_name in syms_names_lib)

            foo_idx_exe = findfirst(syms_names_exe .== foo_sym_name)
            main_idx_exe = findfirst(syms_names_exe .== main_sym_name)
            foo_idx_lib = findfirst(syms_names_lib .== foo_sym_name)

            @test foo_idx_exe != 0
            @test main_idx_exe != 0
            @test foo_idx_lib != 0

            # definedness doesn't seem to be for COFF files...
            if !isa(oh_exe, COFFHandle)
                @test isundef(syms_exe[foo_idx_exe])
                @test !isundef(syms_exe[main_idx_exe])
                @test !isundef(syms_lib[foo_idx_lib])
            end

            @test !islocal(syms_exe[foo_idx_exe])
            @test !islocal(syms_exe[main_idx_exe])
            @test !islocal(syms_lib[foo_idx_lib])

            # COFF symbols are followed by auxiliary records, which are skipped
            if isa(oh_exe, COFFHandle)
                for (oh, syms) in ((oh_exe, syms_exe), (oh_lib, syms_lib))
                    naux = [ObjectFile.deref(sym).NumberOfAuxSymbols for sym in syms]
                    @test length(syms) + sum(naux) == header(oh).NumberOfSymbols
                    @test ObjectFile.symbol_number(syms[end]) + naux[end] == header(oh).NumberOfSymbols
                    # ... and are not symbols themselves
                    aux_idx = findfirst(>(0), naux)
                    if aux_idx !== nothing
                        @test_throws ArgumentError symbol_by_number(Symbols(oh), symbol_number(syms[aux_idx]) + 1)
                    end
                end
            end

            # Each symbol is found again by its number
            for syms in (Symbols(oh_exe), Symbols(oh_lib))
                @test all(symbol_number(symbol_by_number(syms, symbol_number(sym))) == symbol_number(sym) &&
                          symbol_name(symbol_by_number(syms, symbol_number(sym))) == symbol_name(sym) for sym in syms)
            end

            # Global detection doesn't seem to be working on OSX...
            if !isa(oh_exe, MachOHandle)
                @test isglobal(syms_exe[foo_idx_exe])
                @test isglobal(syms_exe[main_idx_exe])
                @test isglobal(syms_lib[foo_idx_lib])
            end

            if isa(oh_exe, ELFHandle)
                sections = Sections(oh_exe)
                dynsym = Symbols(only(findall(sections, ".dynsym")))
                symtab = Symbols(only(findall(sections, ".symtab")))

                @test section_name(Section(dynsym)) == ".dynsym"
                @test section_number(Section(dynsym)) != section_number(Section(symtab))
                @test section_number(Section(dynsym)) == section_number(Section(Symbols(dynsym[2])))
                @test symbol_number(dynsym[2]) == 2
                @test length(dynsym) <= length(symtab)
                @test symbol_name(dynsym[2]) == "_ITM_deregisterTMCloneTable"
            end
        end

        @testset "Printing" begin
            # Print out to an IOContext that will limit long lists
            io = IOContext(stdout, :limit => true)

            # Helper that shows the type, then the value:
            function tshow(x)
                type_name = typeof(x).name.name
                println(io, "INFO: Showing $(type_name)")
                show(io, x)
                print(io, "\n")
            end

            # Show printing of a Handle
            tshow(oh_lib)

            # Test showing of the header
            tshow(header(oh_lib))

            # Test showing of Sections
            sects = Sections(oh_exe)
            tshow(sects)
            tshow(sects[1])

            # Test showing of Segments on non-COFF
            if !isa(oh_exe, COFFHandle)
                segs = Segments(oh_lib)
                tshow(segs)
                tshow(segs[1])
            end

            # Test showing of Symbols
            syms = Symbols(oh_exe)
            tshow(syms)
            tshow(syms[1])

            # Test showing of RPath and DynamicLinks
            rpath = RPath(oh_exe)
            tshow(rpath)

            dls = DynamicLinks(oh_exe)
            tshow(dls)
            tshow(dls[1])
        end
    end
end

function test_fat_libfoo(file)
    ohs = readmeta(file isa IO ? file : open(file, "r"))
    @test isa(ohs, FatMachOHandle)
    @test length(ohs) == 2
    ntotal, n64 = 0, 0
    for oh in ohs
        ntotal += 1
        n64 += is64bit(oh)
    end
    @test ntotal == 2
    @test n64 == 1

    handles = collect(ohs)
    @test handles isa Vector{<:MachOHandle}
    @test length(handles) == 2
end

function test_metal(file)
    ohs = readmeta(open(file, "r"))
    @test isa(ohs, FatMachOHandle)
    @test length(ohs) == 2

    let oh = ohs[1]
        @test oh.header isa MachO.MachOHeader64
        @test findfirst(Sections(oh), "__TEXT,__compute") !== nothing
    end

    let oh = ohs[2]
        @test oh.header isa MachO.MetallibHeader
    end
end

# Run ELF tests
test_libfoo_and_fooifier("./linux32/fooifier", "./linux32/libfoo.so")
test_libfoo_and_fooifier("./linux64/fooifier", "./linux64/libfoo.so")

# Run MachO tests
test_libfoo_and_fooifier("./mac64/fooifier", "./mac64/libfoo.dylib")
test_fat_libfoo("./mac64/libfoo_fat.dylib")
test_fat_libfoo(IOBuffer(read("./mac64/libfoo_fat.dylib")))
test_fat_libfoo("./mac64/libfoo_fat64.dylib")
test_fat_libfoo(IOBuffer(read("./mac64/libfoo_fat64.dylib")))
test_metal("./macmetal/dummy")

@testset "MachO object without dylib dependencies" begin
    oh = only(readmeta(open("./macobj/foo.o", "r")))
    @test oh isa MachOHandle
    @test isrelocatable(oh)
    @test isempty(DynamicLinks(oh))
    @test isempty(path.(DynamicLinks(oh)))
    @test isempty(rpaths(RPath(oh)))
end

@testset "MachO minimum OS version" begin
    # LC_VERSION_MIN_MACOSX
    let oh = only(readmeta(open("./mac64/libfoo.dylib", "r")))
        @test min_os_version(oh) == v"10.8.0"
        @test sdk_version(oh) == v"10.10.0"
        @test build_platform(oh) == MachO.PLATFORM_MACOS
        cmds = MachO.findall(MachOLoadCmds(oh), MachOVersionMinCmd)
        @test length(cmds) == 1
        @test min_os_version(only(cmds)) == v"10.8.0"
        @test sdk_version(only(cmds)) == v"10.10.0"
        @test build_platform(only(cmds)) == MachO.PLATFORM_MACOS
        @test sprint(show, deref(only(cmds))) == "VersionMinCmd: MACOS 10.8.0 (SDK 10.10.0)"
    end

    # Each slice of a fat binary carries its own version command
    for oh in readmeta(open("./macfat/libfoo.dylib", "r"))
        @test min_os_version(oh) == v"10.12.0"
    end

    # LC_BUILD_VERSION
    let oh = only(readmeta(open("./libjulias/libjulia.1.10.10.dylib", "r")))
        @test min_os_version(oh) == v"11.0.0"
        @test sdk_version(oh) == v"13.3.0"
        @test build_platform(oh) == MachO.PLATFORM_MACOS
        cmd = only(MachO.findall(MachOLoadCmds(oh), MachOBuildVersionCmd))
        @test min_os_version(cmd) == v"11.0.0"
        @test sdk_version(cmd) == v"13.3.0"
        @test build_platform(cmd) == MachO.PLATFORM_MACOS
        @test sprint(show, deref(cmd)) == "BuildVersionCmd: MACOS 11.0.0 (SDK 13.3.0)"
    end
end

# Run COFF tests
test_libfoo_and_fooifier("./win32/fooifier.exe", "./win32/libfoo.dll")
test_libfoo_and_fooifier("./win64/fooifier.exe", "./win64/libfoo.dll")


# Ensure that ELF version stuff works
@testset "ELF Version Info Parsing" begin
    using ObjectFile.ELF

    # Assuming the version structs in the file are correct, test that we read
    # them correctly (and calculate hashes correctly).
    function check_verdef(v::ELF.ELFVersionEntry)
        @test v.ver_def.vd_version == 1
        @test v.ver_def.vd_cnt == length(v.names)
        if length(v.names) > 0
            @test v.ver_def.vd_hash == ELFHash(Vector{UInt8}(v.names[1]))
        end
    end
    function check_verneed(v::ELF.ELFVersionNeededEntry)
        @test v.ver_need.vn_version == 1
        @test v.ver_need.vn_cnt == length(v.auxes) == length(v.names)
        for i in 1:length(v.names)
            @test v.auxes[i].vna_hash == ELFHash(Vector{UInt8}(v.names[i]))
        end
    end

    libstdcxx_path = "./linux64/libstdc++.so.6"

    # Extract all pieces of `.gnu.version_d` from libstdc++.so, find the `GLIBCXX_*`
    # symbols, and use the maximum version of that to find the GLIBCXX ABI version number
    readmeta(libstdcxx_path) do ohs
        oh = only(ohs)
        verdef_symbols = unique(vcat((x -> x.names).(ELFVersionData(oh))...))
        verdef_symbols = filter(x -> startswith(x, "GLIBCXX_"), verdef_symbols)
        max_version = maximum([VersionNumber(split(v, "_")[2]) for v in verdef_symbols])
        @test max_version == v"3.4.25"
    end

    for p in ["./linux32/fooifier", "./linux32/libfoo.so",
              "./linux64/fooifier", "./linux64/libfoo.so",
              "./linux64/libstdc++.so.6"]
        readmeta(p) do ohs
            oh = only(ohs)
            foreach(check_verdef, ELFVersionData(oh))
            foreach(check_verneed, ELFVersionNeededData(oh))
        end
    end

    # `test/splitdebug/libfoo.so` defines `FOO_1.0` and needs `GLIBC_*` from libc
    readmeta("./splitdebug/libfoo.so") do ohs
        oh = only(ohs)
        verdefs = ELFVersionData(oh)
        foreach(check_verdef, verdefs)
        @test "FOO_1.0" in vcat((x -> x.names).(verdefs)...)
        verneeds = ELFVersionNeededData(oh)
        foreach(check_verneed, verneeds)
        @test length(verneeds) == 1
        @test all(startswith("GLIBC_"), only(verneeds).names)
        @test strtab_lookup(StrTab(findfirst(Sections(oh), ".dynstr")), only(verneeds).ver_need.vn_file) == "libc.so.6"
    end
end

# Corrupt the version sections of `test/splitdebug/libfoo.so` in memory, and
# check that the version readers stop at the section bounds.
@testset "ELF version sections out of bounds" begin
    using ObjectFile.ELF

    data = read("./splitdebug/libfoo.so")
    load(data) = only(readmeta(IOBuffer(data)))

    # Find a section's header and its contents in `data` (0-based offsets)
    oh = load(data)
    @test is64bit(oh) && endianness(oh) == :LittleEndian
    function section_info(name)
        s = findfirst(Sections(oh), name)
        hdr = header(oh).e_shoff + (section_number(s) - 1) * header(oh).e_shentsize
        return hdr, Int(section_offset(s)), Int(section_size(s))
    end
    # `Elf64_Shdr.sh_size` is at byte 32 of the section header
    function with_size(name, size)
        hdr, _, _ = section_info(name)
        d = copy(data)
        d[hdr+33:hdr+40] = reinterpret(UInt8, [UInt64(size)])
        return d
    end
    function with_u32(name, field_offset, value)
        _, off, _ = section_info(name)
        d = copy(data)
        d[off+field_offset+1:off+field_offset+4] = reinterpret(UInt8, [UInt32(value)])
        return d
    end

    # Sanity-check the layout these patches assume
    @test length(ELFVersionNeededData(oh)) == 1
    vn = only(ELFVersionNeededData(oh)).ver_need
    @test vn.vn_aux == 16 && vn.vn_next == 0
    @test strtab_lookup(StrTab(findfirst(Sections(oh), ".dynstr")), vn.vn_file) == "libc.so.6"
    _, _, verneed_size = section_info(".gnu.version_r")
    _, _, verdef_size = section_info(".gnu.version_d")
    _, _, dynstr_size = section_info(".dynstr")

    # Zero-length sections hold no entries
    @test isempty(ELFVersionNeededData(load(with_size(".gnu.version_r", 0))))
    @test isempty(ELFVersionData(load(with_size(".gnu.version_d", 0))))

    # Truncated sections: shorter than one entry, or cutting off the last aux
    @test_throws ErrorException ELFVersionNeededData(load(with_size(".gnu.version_r", 8)))
    @test_throws ErrorException ELFVersionNeededData(load(with_size(".gnu.version_r", verneed_size - 1)))
    @test_throws ErrorException ELFVersionData(load(with_size(".gnu.version_d", 8)))
    @test_throws ErrorException ELFVersionData(load(with_size(".gnu.version_d", verdef_size - 1)))

    # `vn_next` (byte 12) or `vn_aux` (byte 8) pointing past the end
    @test_throws ErrorException ELFVersionNeededData(load(with_u32(".gnu.version_r", 12, verneed_size)))
    @test_throws ErrorException ELFVersionNeededData(load(with_u32(".gnu.version_r", 8, 0x7fffffff)))
    # `vna_name` (byte 8 of the aux) pointing outside of `.dynstr`
    @test_throws ErrorException ELFVersionNeededData(load(with_u32(".gnu.version_r", vn.vn_aux + 8, dynstr_size)))
    # `vd_next` (byte 16) pointing past the end
    @test_throws ErrorException ELFVersionData(load(with_u32(".gnu.version_d", 16, verdef_size)))
end

# `objcopy --only-keep-debug` turns the loadable sections into `SHT_NOBITS`:
# their headers stay, but their contents are gone, so there is nothing to read.
@testset "ELF split debuginfo" begin
    using ObjectFile.ELF

    readmeta("./splitdebug/libfoo.so") do ohs
        oh = only(ohs)
        sections = Sections(oh)
        for name in (".dynamic", ".dynsym", ".dynstr", ".gnu.version_d", ".gnu.version_r")
            @test section_has_contents(findfirst(sections, name))
        end
        @test !section_has_contents(findfirst(sections, ".bss"))
        @test !isempty(ELFVersionData(oh))
        @test !isempty(ELFVersionNeededData(oh))
        @test !isempty(ELF.ELFDynEntries(oh))
        @test path.(DynamicLinks(oh)) == ["libc.so.6"]
        @test !isempty(Symbols(only(findall(sections, ".dynsym"))))
    end

    readmeta("./splitdebug/libfoo.so.debug") do ohs
        oh = only(ohs)
        sections = Sections(oh)
        for name in (".dynamic", ".dynsym", ".dynstr", ".gnu.version_d", ".gnu.version_r")
            s = findfirst(sections, name)
            @test section_type(s) == ELF.SHT_NOBITS
            @test !section_has_contents(s)
        end
        @test section_has_contents(findfirst(sections, ".symtab"))

        @test isempty(ELFVersionData(oh))
        @test isempty(ELFVersionNeededData(oh))
        @test isempty(ELF.ELFDynEntries(oh))
        @test isempty(DynamicLinks(oh))
        @test isempty(rpaths(RPath(oh)))
        @test isempty(Symbols(only(findall(sections, ".dynsym"))))

        # `.symtab` is debug info, so it is kept, and still readable
        syms = Symbols(oh)
        @test Section(syms) == findfirst(sections, ".symtab")
        @test "foo" in symbol_name.(syms)
    end
end

# A relocatable object has no `.dynamic` section (and no other dynamic-linking
# sections or program headers), so its dynamic linkage info is empty.
@testset "ELF relocatable object" begin
    using ObjectFile.ELF

    readmeta("./elfobj/foo.o") do ohs
        oh = only(ohs)
        @test oh isa ELFHandle
        @test isrelocatable(oh)
        @test !isdynamic(oh)
        @test findfirst(Sections(oh), ".dynamic") === nothing

        @test isempty(ELF.ELFDynEntries(oh))
        dls = DynamicLinks(oh)
        @test isempty(dls)
        @test isempty(path.(dls))
        @test Section(dls) === nothing
        @test handle(dls) === oh
        @test_throws ErrorException StrTab(dls)
        rpath = RPath(oh)
        @test isempty(rpaths(rpath))
        @test isempty(canonical_rpaths(rpath))
        @test Section(rpath) === nothing
        @test handle(rpath) === oh
        @test isempty(find_libraries(oh))
        @test sprint(show, dls) == "ELF DynamicLinks"
        @test sprint(show, rpath) == "ELF RPath"

        @test isempty(ELFVersionData(oh))
        @test isempty(ELFVersionNeededData(oh))
        @test isempty(Segments(oh))
        @test "foo" in symbol_name.(Symbols(oh))
        @test "bar" in symbol_name.(Symbols(oh))
    end
end

# Position-independent executables are `ET_DYN`, like shared libraries, and are
# told apart by `DF_1_PIE`; see `test/elfpie/build.sh`.
@testset "ELF executable or library" begin
    using ObjectFile.ELF

    @testset "$(file)" for (file, exe, lib, pie) in (
            # PIEs with `DF_1_PIE`
            ("./elfpie/pie_x86_64",        true,  false, true),
            ("./elfpie/pie_i686",          true,  false, true),
            # A PIE without `DF_1_PIE` is taken for a library, even with `PT_INTERP`
            ("./elfpie/pie_noflag_x86_64", false, true,  false),
            # Non-PIE (`ET_EXEC`) executables
            ("./linux64/fooifier",         true,  false, false),
            ("./linux32/fooifier",         true,  false, false),
            # Shared libraries
            ("./linux64/libfoo.so",        false, true,  false),
            ("./linux32/libfoo.so",        false, true,  false),
            ("./linux64/libstdc++.so.6",   false, true,  false),
            # Split debuginfo has no `.dynamic` contents to read
            ("./splitdebug/libfoo.so.debug", false, true, false),
            # Relocatable object, no `.dynamic` section
            ("./elfobj/foo.o",             false, false, false),
        )
        readmeta(file) do ohs
            oh = only(ohs)
            @test oh isa ELFHandle
            @test isexecutable(oh) == exe
            @test islibrary(oh) == lib
            @test ELF.ispie(oh) == pie
            @test isrelocatable(oh) == (file == "./elfobj/foo.o")
        end
    end

    readmeta("./elfpie/pie_x86_64") do ohs
        oh = only(ohs)
        flags = only(ELF.ELFDynEntries(oh, [ELF.DT_FLAGS_1]))
        @test deref(flags).d_val & ELF.DF_1_PIE != 0
        @test ELF.DF_1_FLAGS[ELF.DF_1_PIE] == "PIE"
    end
end

# Ensure that these tricksy win32 files work
@testset "git win32 problems" begin
    # Test that 6a66694a8dd5ca85bd96fe6236f21d5b183e7de6 fix worked
    libmsobj_path = "./win32/msobj140.dll"

    dynamic_links = readmeta(libmsobj_path) do ohs
        oh = only(ohs)
        path.(DynamicLinks(oh))
    end

    @test "KERNEL32.dll" in dynamic_links
    @test "api-ms-win-crt-heap-l1-1-0.dll" in dynamic_links
    @test "api-ms-win-crt-convert-l1-1-0.dll" in dynamic_links
    @test "api-ms-win-crt-runtime-l1-1-0.dll" in dynamic_links

    whouses_exe = "./win32/WhoUses.exe"
    dynamic_links = readmeta(whouses_exe) do ohs
        oh = only(ohs)
        path.(DynamicLinks(oh))
    end

    @test "ADVAPI32.dll" in dynamic_links
    @test "KERNEL32.dll" in dynamic_links
    @test "libstdc++-6.dll" in dynamic_links
end

# Fixtures are generated by `./dlls/build.sh`
@testset "DLL exports" begin
    @testset "$(arch)" for arch in ("x86_64", "i686")
        oh = only(readmeta(open("./dlls/foo_$(arch).dll", "r")))
        @test islibrary(oh)
        # The DLL records the name its `.def` file gave it, not that of its file
        @test dll_name(oh) == "libfoo.dll"
        # GNU `ld` writes an import table, if an empty one
        @test isdynamic(oh)
        @test isempty(DynamicLinks(oh))

        exps = COFFExports(oh)
        @test [(e.ordinal, e.name) for e in exps] ==
              [(3, "bar"), (4, "foo"), (5, "fwd"), (6, "qux"), (7, nothing)]
        # `fwd` is forwarded to another DLL, the others are defined by this one
        fwd = only(e for e in exps if e.name == "fwd")
        @test fwd.forwarder == "KERNEL32.GetTickCount"
        @test repr(fwd) == "COFF export @5 fwd -> KERNEL32.GetTickCount"
        @test all(e.forwarder === nothing for e in exps if e !== fwd)
        @test repr(last(exps)) == "COFF export @7 (no name)"
        # ... at the address of the symbol in the DLL
        text = only(s for s in Sections(oh) if section_name(s) == ".text")
        data = only(s for s in Sections(oh) if section_name(s) == ".data")
        for e in exps
            e === fwd && continue
            s = e.name == "bar" ? data : text
            @test section_address(s) <= e.rva < section_address(s) + section_size(s)
        end
    end

    @testset "lld" begin
        # `lld-link` merges the import table into `.rdata`...
        oh = only(readmeta(open("./dlls/bar_lld.dll", "r")))
        @test !(".idata" in section_name.(Sections(oh)))
        @test isdynamic(oh)
        @test path.(DynamicLinks(oh)) == ["KERNEL32.dll"]
        @test dll_name(oh) == "bar_lld.dll"
        @test [(e.ordinal, e.name, e.forwarder) for e in COFFExports(oh)] == [(1, "bar", nothing)]

        # ... and leaves it out of a DLL that imports nothing
        oh = only(readmeta(open("./dlls/foo_lld.dll", "r")))
        @test data_directory(oh, :ImportTable) === nothing
        @test data_directory(oh, :ExportTable) !== nothing
        @test !isdynamic(oh)
        @test isempty(DynamicLinks(oh))
        @test dll_name(oh) == "foo_lld.dll"
        @test_throws ArgumentError data_directory(oh, :NotADirectory)
    end

    @testset "delay-loaded $(arch)" for arch in ("x86_64", "i686")
        # `delay_*.dll` only imports from a DLL that it loads on first use
        data = read("./dlls/delay_$(arch).dll")
        oh = only(readmeta(IOBuffer(data)))
        @test data_directory(oh, :ImportTable) === nothing
        @test isdynamic(oh)
        @test path.(DynamicLinks(oh)) == ["KERNEL32.dll"]

        # Old linkers wrote addresses rather than RVAs, which only fit 32-bit images
        if arch == "i686"
            dir = data_directory(oh, :DelayImportDescriptor)
            offset = ObjectFile.COFF.rva_offset(oh, dir.VirtualAddress)
            descriptor = reinterpret(UInt32, @view data[offset+1:offset+8])
            @test descriptor[1] == 1
            descriptor[1] = 0
            descriptor[2] += oh.opt_header.windows.ImageBase
            @test path.(DynamicLinks(only(readmeta(IOBuffer(data))))) == ["KERNEL32.dll"]
        end
    end

    # Executables and object files export nothing
    for file in ("./win64/fooifier.exe", "./coff/foo_x86_64.obj")
        oh = only(readmeta(open(file, "r")))
        @test dll_name(oh) === nothing
        @test isempty(COFFExports(oh))
    end
    oh = only(readmeta(open("./coff/foo_x86_64.obj", "r")))
    @test data_directory(oh, :ImportTable) === nothing
    @test !isdynamic(oh)

    # Existing fixtures record their own names
    @test dll_name(only(readmeta(open("./win64/libfoo.dll", "r")))) == "libfoo.dll"
    @test dll_name(only(readmeta(open("./win32/msobj140.dll", "r")))) == "msobj140.dll"
    @test length(COFFExports(only(readmeta(open("./win32/msobj140.dll", "r"))))) == 32
end

@testset "image imports" begin
    imports(oh) = [(imp.dll, something(import_name(imp), Int(imp.ordinal_or_hint))) for imp in COFFImports(oh)]

    oh = only(readmeta(open("./win64/fooifier.exe", "r")))
    @test ("libfoo.dll", "foo") in imports(oh)
    @test unique(imp.dll for imp in COFFImports(oh)) == path.(DynamicLinks(oh))
    imp = only(imp for imp in COFFImports(oh) if imp.dll == "libfoo.dll")
    @test repr(imp) == "COFF image import: foo from libfoo.dll"

    # What the executable imports is what the DLL exports
    for dir in ("win32", "win64")
        exe = only(readmeta(open("./$(dir)/fooifier.exe", "r")))
        dll = only(readmeta(open("./$(dir)/libfoo.dll", "r")))
        names = [name for (from, name) in imports(exe) if from == dll_name(dll)]
        @test !isempty(names)
        @test names ⊆ [e.name for e in COFFExports(dll)]
    end

    @testset "$(arch)" for arch in ("x86_64", "i686")
        oh = only(readmeta(open("./dlls/ordinal_$(arch).dll", "r")))
        @test sort(imports(oh); by = string) == [("foo.dll", "foo"), ("foo.dll", 7)]
        imp = only(imp for imp in COFFImports(oh) if import_name(imp) === nothing)
        @test repr(imp) == "COFF image import: @7 from foo.dll"

        # DLLs that are loaded on first use are covered too
        oh = only(readmeta(open("./dlls/delay_$(arch).dll", "r")))
        @test imports(oh) == [("KERNEL32.dll", "GetTickCount")]
    end

    # Images may import nothing, and object files have no import table
    for file in ("./dlls/foo_x86_64.dll", "./dlls/foo_lld.dll", "./coff/foo_x86_64.obj")
        @test isempty(COFFImports(only(readmeta(open(file, "r")))))
    end
end

using Mmap
@testset "Finding dep_libs" begin
    function find_dep_libs(file)
        obj = only(readmeta(open(file, "r")))
        syms = collect(Symbols(obj))
        syms_names = symbol_name.(syms)
        sym = syms[findfirst(syms_names .== mangle_symbol_name(obj, "dep_libs"))]
        offset = symbol_offset(sym)
        filem = Mmap.mmap(file)
        data = String(filem[offset: (offset + 255)])
        @test contains(data, "libjulia-internal")
        @test contains(data, "libjulia-codegen")
        @test contains(data, "libopenlibm")
    end
    for file in readdir("./libjulias")
        find_dep_libs(joinpath("./libjulias", file))
    end
end

# Fixtures are generated by `./archives/build.sh`
@testset "Archives" begin
    member_names = ["foo.o", "bar_with_a_long_name.o"]

    @testset "$(file)" for (file, kind, H, names) in (
            ("libfoo_gnu.a", :gnu, ELFHandle, member_names),
            ("libfoo_gnu_nosymtab.a", :gnu, ELFHandle, member_names),
            ("libfoo_gnu64.a", :gnu64, ELFHandle, member_names),
            ("libfoo_darwin.a", :bsd, MachOHandle, member_names),
            ("libfoo_darwin64.a", :bsd64, MachOHandle, member_names),
            ("libfoo_bsd_nosymtab.a", :bsd, MachOHandle, member_names),
            # `llvm-lib` orders members by name
            ("foo.lib", :coff, COFFHandle, reverse(member_names)),
        )
        ah = readmeta(open(joinpath("./archives", file), "r"), ArchiveHandle)
        @test archive_kind(ah) == kind
        @test !isthin(ah)
        @test length(ah) == 2
        @test eltype(ah) == ArchiveMember
        # Symbol and name tables are not listed as members
        @test [m.name for m in ah] == names
        # An archive is an indexable collection of its members
        @test collect(ah) == [ah[i] for i in keys(ah)]
        @test (ah[begin], ah[end]) == (first(ah), last(collect(ah)))
        @test findfirst(m -> m.name == names[end], ah) == lastindex(ah)
        @test all(m.mode == 0o644 for m in ah)

        for member in ah
            data = read(ah, member)
            @test length(data) == member.size
            # Each member is an object file of the archive's platform...
            if H !== nothing
                oh = only(readmeta(ah, member))
                @test oh isa H
                @test isrelocatable(oh)
                syms = symbol_name.(Symbols(oh))
                fn = startswith(member.name, "foo") ? "foo" : "bar"
                @test mangle_symbol_name(oh, fn) in syms
                # `bar()` calls `foo()`, which another member defines
                foo_sym = only(sym for sym in Symbols(oh) if symbol_name(sym) == mangle_symbol_name(oh, "foo"))
                @test isundef(foo_sym) == (fn == "bar")
                # ... and reads the same as it would on its own
                @test oh.header == only(readmeta(IOBuffer(data))).header
            end
        end
    end

    @testset "thin archive" begin
        ah = readmeta(open("./archives/libfoo_thin.a", "r"), ArchiveHandle)
        @test isthin(ah)
        @test archive_kind(ah) == :gnu
        @test [m.name for m in ah] == member_names
        @test all(m.offset === nothing for m in ah)
        @test_throws ArgumentError read(ah, first(ah))
        @test_throws ArgumentError readmeta(ah, first(ah))
    end

    @testset "import library" begin
        # The members of an import library all name the DLL they import from
        ah = readmeta(open("./archives/libfoo.dll.a", "r"), ArchiveHandle)
        @test archive_kind(ah) == :gnu
        @test all(m.name == "foo.dll" for m in ah)

        # Each exported function is a short import object; the other members are the
        # object files that describe the DLL itself
        imports = COFFImportObject[]
        for member in ah
            try
                push!(imports, readmeta(ah, member, COFFImportObject))
            catch e
                isa(e, MagicMismatch) || rethrow()
                @test only(readmeta(ah, member)) isa COFFHandle
            end
        end
        @test sort([obj.symbol for obj in imports]) == ["bar", "foo"]
        for obj in imports
            @test obj.dll == "foo.dll"
            @test header(obj).Machine == ObjectFile.COFF.IMAGE_FILE_MACHINE_AMD64
            @test import_type(obj) == ObjectFile.COFF.IMPORT_OBJECT_CODE
            @test import_name_type(obj) == ObjectFile.COFF.IMPORT_OBJECT_NAME
            @test repr(obj) == "COFF import object (CODE): $(obj.symbol) from foo.dll"
        end
    end

    @testset "import objects" begin
        # Build a short import object out of its header fields and names
        function import_object(names...; sig2 = 0xffff, version = 0, flags = 0)
            data = join(string.(names, "\0"))
            io = IOBuffer()
            write(io, UInt16(0), UInt16(sig2), UInt16(version), UInt16(0x8664),
                      UInt32(0), UInt32(sizeof(data)), UInt16(7), UInt16(flags), data)
            return readmeta(seekstart(io), COFFImportObject)
        end

        # The symbol, name type, name and type of each import object in a library
        function import_objects(file)
            ah = readmeta(open(joinpath("./archives", file), "r"), ArchiveHandle)
            objs = COFFImportObject[]
            for member in ah
                ObjectFile.Archive.seek_member(ah, member)
                pos = position(ah.io)
                found = ObjectFile.COFF.isimportobject(ah.io)
                # Checking for an import object does not move the stream
                @test position(ah.io) == pos
                if found
                    push!(objs, readmeta(ah, member, COFFImportObject))
                end
            end
            @test all(obj.dll == "foo.dll" for obj in objs)
            return [(obj.symbol, COFF.IMPORT_OBJECT_NAME_TYPE[import_name_type(obj)], import_name(obj), import_type_string(obj)) for obj in objs]
        end
        @test import_objects("libfoo_llvm_x86_64.dll.a") == [
            ("foo", "NAME", "foo", "CODE"),
            ("bar", "NAME", "bar", "DATA"),
            ("baz", "ORDINAL", nothing, "CODE"),
            ("qux", "NAME", "qux", "CODE"),
        ]
        @test import_objects("libfoo_llvm_i686.dll.a") == [
            ("_foo", "NAME_NO_PREFIX", "foo", "CODE"),
            ("_bar", "NAME_NO_PREFIX", "bar", "DATA"),
            ("_baz", "ORDINAL", nothing, "CODE"),
            ("_qux@8", "NAME_UNDECORATE", "qux", "CODE"),
        ]
        # ARM64EC functions have a decorated symbol, and are exported without it
        @test import_objects("libfoo_llvm_arm64ec.dll.a") == [("#foo", "NAME_EXPORTAS", "foo", "CODE")]

        # Objects with the same signature but a later version (`/bigobj` and LTCG
        # objects) are not import objects, nor is anything else
        @test_throws MagicMismatch import_object("baz", "foo.dll"; version = 2)
        @test_throws MagicMismatch import_object("baz", "foo.dll"; sig2 = 0)
        @test_throws MagicMismatch readmeta(open("./win64/libfoo.dll", "r"), COFFImportObject)
        @test_throws ArgumentError import_object("baz")

        # Invalid types, and a missing name for `IMPORT_OBJECT_NAME_EXPORTAS`
        @test import_type_string(import_object("baz", "foo.dll"; flags = 0x3)) == "Unknown Import Type (0x3)"
        @test_throws ArgumentError import_name(import_object("baz", "foo.dll"; flags = 0x5 << 2))
        @test_throws ArgumentError import_object("baz", "foo.dll"; flags = 0x4 << 2)

        # Other files are not import objects, however short
        @test !ObjectFile.COFF.isimportobject(IOBuffer(b"\0\0"))
        @test !ObjectFile.COFF.isimportobject(open("./win64/libfoo.dll", "r"))
    end

    @testset "import library $(file)" for (file, dll, imps) in (
            # LLVM (like MSVC) uses short import objects, GNU `dlltool` and `ld`
            # regular objects.  On i686, `-k` (`--kill-at`) imports `qux@8` as `qux`.
            ("libfoo_llvm_x86_64.dll.a", "foo.dll", [
                ("bar", "bar", :DATA), ("baz", 7, :CODE), ("foo", "foo", :CODE), ("qux", "qux", :CODE)]),
            ("libfoo_llvm_aarch64.dll.a", "foo.dll", [
                ("bar", "bar", :DATA), ("baz", 7, :CODE), ("foo", "foo", :CODE), ("qux", "qux", :CODE)]),
            ("libfoo_llvm_i686.dll.a", "foo.dll", [
                ("_bar", "bar", :DATA), ("_baz", 7, :CODE), ("_foo", "foo", :CODE), ("_qux@8", "qux", :CODE)]),
            ("libfoo_gnu_x86_64.dll.a", "foo.dll", [
                ("bar", "bar", :DATA), ("baz", 7, :CODE), ("foo", "foo", :CODE), ("qux", "qux", :CODE)]),
            ("libfoo_gnu_i686.dll.a", "foo.dll", [
                ("_bar", "bar", :DATA), ("_baz", 7, :CODE), ("_foo", "foo", :CODE), ("_qux@8", "qux", :CODE)]),
            ("libfoo.dll.a", "foo.dll", [("bar", "bar", :CODE), ("foo", "foo", :CODE)]),
            # `also_foo` is an alias, which imports `foo` too
            ("libfoo_alias_llvm_x86_64.dll.a", "foo.dll", [("also_foo", "foo", :CODE), ("foo", "foo", :CODE)]),
            ("libfoo_alias_llvm_i686.dll.a", "foo.dll", [("_also_foo", "foo", :CODE), ("_foo", "foo", :CODE)]),
            # GNU libraries for delay-loading describe their DLL differently
            ("libfoo_delay_gnu_x86_64.dll.a", "foo.dll", [
                ("bar", "bar", :DATA), ("baz", 7, :CODE), ("foo", "foo", :CODE)]),
            ("libfoo_delay_gnu_i686.dll.a", "foo.dll", [
                ("_bar", "bar", :DATA), ("_baz", 7, :CODE), ("_foo", "foo", :CODE)]),
        )
        ah = readmeta(open(joinpath("./archives", file), "r"), ArchiveHandle)
        @test isimportlibrary(ah)
        @test import_dlls(ah) == [dll]
        found = sort(COFFImports(ah); by = imp -> imp.symbol)
        @test all(imp.dll == dll for imp in found)
        machine = occursin("i686", file) ? ObjectFile.COFF.IMAGE_FILE_MACHINE_I386 :
                  occursin("aarch64", file) ? ObjectFile.COFF.IMAGE_FILE_MACHINE_ARM64 :
                  ObjectFile.COFF.IMAGE_FILE_MACHINE_AMD64
        @test all(imp.machine == machine for imp in found)
        # (an import by ordinal has no name, but its ordinal instead of a hint)
        @test [(imp.symbol, something(imp.name, Int(imp.ordinal_or_hint)), Symbol(import_type_string(imp)))
               for imp in found] == imps
        for imp in found
            by = imp.name === nothing ? "@7" : imp.name
            @test repr(imp) == "COFF import ($(import_type_string(imp))): $(imp.symbol) from $(dll) as $(by)"
        end
    end

    @testset "not an import library" begin
        for file in ("foo.lib", "libfoo_gnu.a", "libfoo_darwin.a", "libfoo_thin.a", "libfoo_bitcode.a")
            ah = readmeta(open(joinpath("./archives", file), "r"), ArchiveHandle)
            @test !isimportlibrary(ah)
            @test isempty(COFFImports(ah))
            @test isempty(import_dlls(ah))
        end
        # LLVM's import libraries hold short import objects, and objects for the DLL
        ah = readmeta(open("./archives/libfoo.dll.a", "r"), ArchiveHandle)
        @test count(member -> ObjectFile.COFF.isimportobject(ah, member), ah) == 2
        @test !any(member -> ObjectFile.COFF.isimportobject(ah, member), readmeta(open("./archives/foo.lib", "r"), ArchiveHandle))
    end

    @testset "bitcode" begin
        # Archives built for link-time optimization hold LLVM bitcode, not object files
        for (file, kind) in (("libfoo_bitcode.a", :gnu), ("libfoo_bitcode_darwin.a", :bsd))
            ah = readmeta(open(joinpath("./archives", file), "r"), ArchiveHandle)
            @test archive_kind(ah) == kind
            @test [m.name for m in ah] == member_names
            for member in ah
                @test isbitcode(ah, member)
                @test isbitcode(IOBuffer(read(ah, member)))
                @test_throws MagicMismatch readmeta(ah, member)
            end
        end

        # Object files are not
        ah = readmeta(open("./archives/libfoo_gnu.a", "r"), ArchiveHandle)
        @test !any(member -> isbitcode(ah, member), ah)
        @test !isbitcode("./linux64/libfoo.so")
        @test !isbitcode(IOBuffer(b"BC"))

        # The stream is left where it was
        io = IOBuffer(b"..BC\xc0\xde")
        skip(io, 2)
        @test isbitcode(io)
        @test position(io) == 2
    end

    @testset "kinds and names" begin
        # Build an archive out of `name => data` members
        function ar(members...; magic = "!<arch>\n")
            io = IOBuffer()
            write(io, magic)
            for (name, data) in members
                write(io, rpad(name, 16), rpad("0", 12), rpad("0", 6), rpad("0", 6),
                          rpad("644", 8), rpad(string(sizeof(data)), 10), "`\n", data)
                isodd(sizeof(data)) && write(io, "\n")
            end
            return readmeta(IOBuffer(take!(io)), ArchiveHandle)
        end
        names(ah) = [m.name for m in ah]

        # An empty archive is the same in every kind
        @test archive_kind(ar()) == :gnu
        @test isempty(ar())
        # Only GNU (and COFF) member names are terminated by a "/"...
        @test archive_kind(ar("foo.o/" => "data")) == :gnu
        @test names(ar("foo.o/" => "data")) == ["foo.o"]
        @test archive_kind(ar("foo.o" => "data")) == :bsd
        @test names(ar("foo.o" => "data")) == ["foo.o"]
        # ... so a symbol table's name is only special in its own kind, and place
        @test names(ar("__.SYMDEF/" => "data")) == ["__.SYMDEF"]
        @test_throws ArgumentError ar("foo.o" => "data", "__.SYMDEF" => "data")
        @test_throws ArgumentError ar("foo.o/" => "data", "/" => "data")
        @test_throws ArgumentError ar("/" => "data", "foo.o/" => "data", "//" => "foo.o/\n")
        # GNU names must be terminated, and long names need a long name table
        @test_throws ArgumentError ar("/" => "data", "foo.o" => "data")
        @test_throws ArgumentError ar("/0" => "data")
        @test_throws ArgumentError ar("//" => "foo.o/\n", "/7" => "data")
        @test_throws ArgumentError ar("//" => "foo.o\n", "/0" => "data")
        @test names(ar("//" => "foo.o/\n", "/0" => "data")) == ["foo.o"]
        # Thin archives are always of the GNU kind
        @test_throws ArgumentError ar("foo.o" => ""; magic = "!<thin>\n")
    end

    @testset "not an archive" begin
        # Archives are only opened when asked for
        @test_throws MagicMismatch readmeta(open("./archives/libfoo_gnu.a", "r"))
        @test_throws MagicMismatch readmeta(open("./linux64/libfoo.so", "r"), ArchiveHandle)
        @test_throws MagicMismatch readmeta(IOBuffer(b"!<arc"), ArchiveHandle)
        # A truncated member header
        @test_throws EOFError readmeta(IOBuffer(b"!<arch>\nfoo.o/"), ArchiveHandle)
    end

    @testset "archive within a fat file" begin
        # A universal archive holds one archive per architecture; open a slice
        # by seeking to it.
        data = read("./archives/libfoo_darwin.a")
        offset = 4096
        fat = vcat(reinterpret(UInt8, hton.(UInt32[0xcafebabe, 1, 0x01000007, 3, offset, length(data), 12])),
                   zeros(UInt8, offset - 28), data)
        mktempdir() do dir
            fat_path = joinpath(dir, "libfoo_universal.a")
            write(fat_path, fat)
            open(fat_path, "r") do io
                fh = readmeta(io, FatMachOHandle)
                seek(io, only(fh.header.archs).offset)
                ah = readmeta(io, ArchiveHandle)
                @test [m.name for m in ah] == member_names
                @test only(readmeta(ah, first(ah))) isa MachOHandle
            end
        end
    end
end

# Fixtures are generated by `./coff/build.sh`
@testset "COFF objects" begin
    @testset "$(arch)" for (arch, platform) in (
            ("x86_64", Platform("x86_64", "windows")),
            ("i686", Platform("i686", "windows")),
            ("aarch64", Platform("aarch64", "windows")),
            ("thumbv7", Platform("armv7l", "windows")),
        )
        oh = only(readmeta(open("./coff/foo_$(arch).obj", "r")))
        @test oh isa COFFHandle
        @test platforms_match(Platform(oh), platform)
        @test is64bit(oh) == (arch in ("x86_64", "aarch64"))
        @test isrelocatable(oh)
        @test !isexecutable(oh)
        @test !islibrary(oh)
        @test isempty(DynamicLinks(oh))
        @test ".text" in section_name.(Sections(oh))
        foo_sym = only(sym for sym in Symbols(oh) if symbol_name(sym) == mangle_symbol_name(oh, "foo"))
        @test isglobal(foo_sym)
        @test !isundef(foo_sym)
        # `foo()` calls nothing
        @test all(isempty(COFFRelocations(s)) for s in Sections(oh) if section_name(s) == ".text")
    end

    @testset "relocations $(arch)" for (arch, call_type) in (
            ("x86_64", "REL32"),
            ("i686", "REL32"),
            ("aarch64", "BRANCH26"),
            ("thumbv7", "BRANCH24T"),
        )
        # `bar()` calls `foo()`, which it does not define
        oh = only(readmeta(open("./coff/bar_$(arch).obj", "r")))
        syms = Symbols(oh)
        text = only(s for s in Sections(oh) if section_name(s) == ".text")
        call = only(COFFRelocations(text))
        @test relocation_type_string(call) == call_type
        foo_sym = relocation_symbol(call, syms)
        @test symbol_name(foo_sym) == mangle_symbol_name(oh, "foo")
        @test isundef(foo_sym)
        @test symbol_number(relocation_symbol(call)) == symbol_number(foo_sym)
        @test deref(symbol_by_number(syms, symbol_number(foo_sym))) == deref(foo_sym)
        @test 0 < relocation_offset(call) - section_offset(text) < section_size(text)
        @test section_number(Section(call)) == section_number(text)
        @test startswith(sprint(show, call), "COFF Relocation ($(call_type)) at 0x")
        @test_throws BoundsError symbol_by_number(syms, 0)
        @test_throws BoundsError symbol_by_number(syms, header(oh).NumberOfSymbols + 1)
    end

    @testset "relocation count overflow" begin
        # A section header counts up to 65535 relocations.  With more, the first one
        # holds the count (including itself) instead.
        function relocations(n; characteristics)
            io = IOBuffer()
            # The header of an object with one section and no symbols
            write(io, UInt16(0x8664), UInt16(1), zeros(UInt8, 16))
            write(io, ".text\0\0\0", zeros(UInt8, 16), UInt32(60), UInt32(0),
                      UInt16(min(n, 0xffff)), UInt16(0), UInt32(characteristics))
            if characteristics != 0
                write(io, UInt32(n + 1), UInt32(0), UInt16(0))
            end
            for idx in 1:n
                write(io, UInt32(idx), UInt32(0), ObjectFile.COFF.IMAGE_REL_AMD64_ADDR32NB % UInt16)
            end
            oh = only(readmeta(seekstart(io), COFFHandle))
            return COFFRelocations(only(Sections(oh)))
        end
        overflow = ObjectFile.COFF.IMAGE_SCN_LNK_NRELOC_OVFL
        for (n, characteristics) in ((0xffff, 0), (0xffff, overflow), (70000, overflow))
            relocs = relocations(n; characteristics)
            @test length(relocs) == n
            @test relocation_offset(first(relocs)) == 1
            @test relocation_offset(last(relocs)) == n
            @test all(r -> relocation_type_string(r) == "ADDR32NB", relocs)
        end
    end

    @testset "not an object" begin
        not_obj(data) = readmeta(IOBuffer(data), COFFHandle)
        @test_throws MagicMismatch not_obj(b"hello, world, this is not an object file")
        # An x86_64 `Machine`, but with an optional header
        @test_throws MagicMismatch not_obj(vcat(b"d\x86", zeros(UInt8, 14), [0x08, 0x00], zeros(UInt8, 2)))
        # ... or with more sections than fit in the file
        @test_throws MagicMismatch not_obj(vcat(b"d\x86", [0xff, 0x00], zeros(UInt8, 16)))
        # An unknown `Machine`
        @test_throws MagicMismatch not_obj(vcat(b"zz", zeros(UInt8, 18)))
    end
end
