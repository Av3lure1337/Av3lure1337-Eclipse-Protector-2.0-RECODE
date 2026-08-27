namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Information about a function mutated into a nullsub stub.
/// </summary>
public readonly record struct FunctionMutationEntry(uint Rva, string TargetType, string Details);

/// <summary>
/// Result of the Function Mutate / nullsub transformation.
/// </summary>
public sealed class FunctionMutationResult
{
    public bool IsManagedAssembly { get; set; }
    public int ExportFunctionsCount { get; set; }
    public int RelocationFunctionsCount { get; set; }
    public int ScannedFunctionsCount { get; set; }
    public int TotalMutated => ExportFunctionsCount + RelocationFunctionsCount + ScannedFunctionsCount;
    public List<FunctionMutationEntry> Entries { get; } = new();
}

/// <summary>
/// Mutates executable PE functions into 'nullsub' stubs (e.g. 'xor rax, rax; ret' / 'xor eax, eax; ret'),
/// wiping out original function bodies so decompilers (such as IDA Pro and Ghidra)
/// analyze and decompile all targets as nullsub_X returning 0.
/// </summary>
public sealed class FunctionMutator
{
    // x64 nullsub: xor rax, rax (48 31 C0) + ret (C3)
    private static readonly byte[] X64NullSub = { 0x48, 0x31, 0xC0, 0xC3 };

    // x86 nullsub: xor eax, eax (31 C0) + ret (C3)
    private static readonly byte[] X86NullSub = { 0x31, 0xC0, 0xC3 };

    // NOP and INT3 padding bytes
    private const byte ByteNop = 0x90;
    private const byte ByteInt3 = 0xCC;

    // IMAGE_SCN_MEM_EXECUTE
    private const uint ScnMemExecute = 0x20000000;
    private const uint ScnCntCode = 0x00000020;

    /// <summary>
    /// Applies nullsub mutation across all identifiable functions in the PE image.
    /// </summary>
    public FunctionMutationResult Apply(PeImage image)
    {
        var result = new FunctionMutationResult();

        // 1. Skip managed .NET assemblies (Directory 14)
        var (clrRva, clrSize) = image.GetDataDirectory(14);
        if (clrRva != 0 && clrSize != 0)
        {
            result.IsManagedAssembly = true;
            return result;
        }

        var buffer = image.Buffer;
        var nullSubStub = image.Is64Bit ? X64NullSub : X86NullSub;
        var mutatedRvas = new HashSet<uint>();

        var entryPointRva = image.AddressOfEntryPoint;

        // 2. Mutate Export Directory Functions (if present)
        MutateExports(image, nullSubStub, entryPointRva, mutatedRvas, result);

        // 3. Mutate Relocation Target Functions inside executable sections
        MutateRelocationTargets(image, nullSubStub, entryPointRva, mutatedRvas, result);

        // 4. Scan Executable Sections for function boundaries / prologues
        ScanAndMutateCodeSections(image, nullSubStub, entryPointRva, mutatedRvas, result);

        return result;
    }

    /// <summary>
    /// Mutates all functions exported by the PE image into nullsub stubs.
    /// </summary>
    private static void MutateExports(
        PeImage image,
        byte[] nullSubStub,
        uint entryPointRva,
        HashSet<uint> mutatedRvas,
        FunctionMutationResult result)
    {
        var (exportRva, exportSize) = image.GetDataDirectory(0);
        if (exportRva == 0 || exportSize == 0)
            return;

        var exportOffset = image.RvaToOffset(exportRva);
        if (exportOffset < 0 || exportOffset + 40 > image.Buffer.Length)
            return;

        var buffer = image.Buffer;
        var numberOfFunctions = ReadUInt32(buffer, exportOffset + 0x14);
        var numberOfNames = ReadUInt32(buffer, exportOffset + 0x18);
        var addressOfFunctionsRva = ReadUInt32(buffer, exportOffset + 0x1C);
        var addressOfNamesRva = ReadUInt32(buffer, exportOffset + 0x20);
        var addressOfNameOrdinalsRva = ReadUInt32(buffer, exportOffset + 0x24);

        var functionsOffset = image.RvaToOffset(addressOfFunctionsRva);
        if (functionsOffset < 0)
            return;

        var namesOffset = addressOfNamesRva != 0 ? image.RvaToOffset(addressOfNamesRva) : -1;
        var ordinalsOffset = addressOfNameOrdinalsRva != 0 ? image.RvaToOffset(addressOfNameOrdinalsRva) : -1;

        // Map ordinal -> Name
        var nameMap = new Dictionary<ushort, string>();
        if (namesOffset >= 0 && ordinalsOffset >= 0)
        {
            for (var n = 0; n < numberOfNames; n++)
            {
                var nameRva = ReadUInt32(buffer, namesOffset + n * 4);
                var nameOff = image.RvaToOffset(nameRva);
                var ordinal = ReadUInt16(buffer, ordinalsOffset + n * 2);
                if (nameOff >= 0)
                {
                    nameMap[ordinal] = image.ReadAsciiString(nameOff);
                }
            }
        }

        for (var i = 0; i < numberOfFunctions; i++)
        {
            var funcRva = ReadUInt32(buffer, functionsOffset + i * 4);
            if (funcRva == 0 || funcRva == entryPointRva)
                continue;

            // Skip forwarded exports (their RVA lies inside the export directory)
            if (funcRva >= exportRva && funcRva < exportRva + exportSize)
                continue;

            var funcOffset = image.RvaToOffset(funcRva);
            if (funcOffset < 0 || funcOffset + nullSubStub.Length > buffer.Length)
                continue;

            if (mutatedRvas.Add(funcRva))
            {
                WriteNullSub(buffer, funcOffset, nullSubStub, wipeLength: 16);
                var exportName = nameMap.TryGetValue((ushort)i, out var nm) ? nm : $"Ordinal_{i}";
                result.ExportFunctionsCount++;
                result.Entries.Add(new FunctionMutationEntry(funcRva, "Export", exportName));
            }
        }
    }

    /// <summary>
    /// Mutates functions pointed to by base relocations inside code sections.
    /// </summary>
    private static void MutateRelocationTargets(
        PeImage image,
        byte[] nullSubStub,
        uint entryPointRva,
        HashSet<uint> mutatedRvas,
        FunctionMutationResult result)
    {
        var (dirRva, dirSize) = image.GetDataDirectory(PeImage.DirectoryBaseReloc);
        if (dirRva == 0 || dirSize == 0)
            return;

        var offset = image.RvaToOffset(dirRva);
        if (offset < 0)
            return;

        var buffer = image.Buffer;
        var end = Math.Min(offset + (int)dirSize, buffer.Length);
        var cursor = offset;

        while (cursor + 8 <= end)
        {
            var pageRva = ReadUInt32(buffer, cursor);
            var blockSize = ReadUInt32(buffer, cursor + 4);

            if (blockSize < 8 || cursor + (int)blockSize > end)
                break;

            var entryCount = ((int)blockSize - 8) / 2;
            var entryPtr = cursor + 8;

            for (var i = 0; i < entryCount; i++)
            {
                var entry = ReadUInt16(buffer, entryPtr + i * 2);
                var type = entry >> 12;
                var offsetInPage = (uint)(entry & 0x0FFF);

                if (type == 0)
                    continue;

                var relocTargetRva = pageRva + offsetInPage;
                var relocTargetOffset = image.RvaToOffset(relocTargetRva);
                if (relocTargetOffset < 0)
                    continue;

                // Read pointer value stored at relocation
                ulong pointerValue = image.Is64Bit
                    ? (relocTargetOffset + 8 <= buffer.Length ? ReadUInt64(buffer, relocTargetOffset) : 0)
                    : (relocTargetOffset + 4 <= buffer.Length ? ReadUInt32(buffer, relocTargetOffset) : 0);

                if (pointerValue == 0)
                    continue;

                // Check if target pointer falls inside this binary's image base
                var imageBase = image.ImageBase;
                if (pointerValue >= imageBase && pointerValue < imageBase + image.SizeOfImage)
                {
                    var targetRva = (uint)(pointerValue - imageBase);
                    if (targetRva == 0 || targetRva == entryPointRva || mutatedRvas.Contains(targetRva))
                        continue;

                    // Verify target is in an executable section
                    var targetOffset = image.RvaToOffset(targetRva);
                    if (targetOffset >= 0 && IsInExecutableSection(image, targetRva))
                    {
                        if (mutatedRvas.Add(targetRva))
                        {
                            WriteNullSub(buffer, targetOffset, nullSubStub, wipeLength: 16);
                            result.RelocationFunctionsCount++;
                            result.Entries.Add(new FunctionMutationEntry(targetRva, "RelocTarget", $"Function pointer at 0x{relocTargetRva:X8}"));
                        }
                    }
                }
            }

            cursor += (int)blockSize;
        }
    }

    /// <summary>
    /// Scans executable sections for function start patterns and replaces them with nullsubs.
    /// </summary>
    private static void ScanAndMutateCodeSections(
        PeImage image,
        byte[] nullSubStub,
        uint entryPointRva,
        HashSet<uint> mutatedRvas,
        FunctionMutationResult result)
    {
        var buffer = image.Buffer;

        for (var i = 0; i < image.NumberOfSections; i++)
        {
            var section = image.GetSection(i);
            var isExecutable = (section.Characteristics & ScnMemExecute) != 0 || (section.Characteristics & ScnCntCode) != 0;
            if (!isExecutable)
                continue;

            var start = (int)section.PointerToRawData;
            var rawSize = (int)section.SizeOfRawData;
            var endExclusive = Math.Min(start + rawSize, buffer.Length);

            var cursor = start;
            while (cursor + 16 <= endExclusive)
            {
                var currentRva = section.VirtualAddress + (uint)(cursor - start);

                // Never mutate the entry point
                if (currentRva == entryPointRva || mutatedRvas.Contains(currentRva))
                {
                    cursor += 4;
                    continue;
                }

                if (IsFunctionPrologue(buffer, cursor, image.Is64Bit))
                {
                    if (mutatedRvas.Add(currentRva))
                    {
                        WriteNullSub(buffer, cursor, nullSubStub, wipeLength: 16);
                        result.ScannedFunctionsCount++;
                        result.Entries.Add(new FunctionMutationEntry(currentRva, "CodeSection", $"Section {section.Name}"));
                        cursor += 16; // Skip past the mutated block
                        continue;
                    }
                }

                cursor++;
            }
        }
    }

    /// <summary>
    /// Writes the nullsub stub and pads the remainder of the function head with INT3/NOP.
    /// </summary>
    private static void WriteNullSub(byte[] buffer, int offset, byte[] nullSubStub, int wipeLength)
    {
        var maxWipe = Math.Min(wipeLength, buffer.Length - offset);
        Array.Copy(nullSubStub, 0, buffer, offset, nullSubStub.Length);

        // Fill remaining bytes with INT3 (0xCC) padding
        for (var i = nullSubStub.Length; i < maxWipe; i++)
        {
            buffer[offset + i] = ByteInt3;
        }
    }

    /// <summary>
    /// Detects typical x86 / x64 function prologue byte patterns.
    /// </summary>
    private static bool IsFunctionPrologue(byte[] data, int offset, bool is64Bit)
    {
        if (offset + 4 > data.Length)
            return false;

        // Check if preceded by padding / ret / int3 boundary
        var isPrecededByBoundary = offset == 0 ||
                                  data[offset - 1] == ByteInt3 ||
                                  data[offset - 1] == ByteNop ||
                                  data[offset - 1] == 0xC3 || // ret
                                  data[offset - 1] == 0x00;

        if (is64Bit)
        {
            // x64: sub rsp, imm8 (48 83 EC xx)
            if (data[offset] == 0x48 && data[offset + 1] == 0x83 && data[offset + 2] == 0xEC)
                return isPrecededByBoundary;

            // x64: push rbp; mov rbp, rsp (55 48 89 E5)
            if (data[offset] == 0x55 && data[offset + 1] == 0x48 && data[offset + 2] == 0x89 && data[offset + 3] == 0xE5)
                return isPrecededByBoundary;

            // x64: mov [rsp+xx], rbx/reg (48 89 5C 24 xx)
            if (data[offset] == 0x48 && data[offset + 1] == 0x89 && (data[offset + 2] == 0x5C || data[offset + 2] == 0x4C) && data[offset + 3] == 0x24)
                return isPrecededByBoundary;

            // x64: push rbx (40 53) or push rdi (40 57) or push rsi (40 56) preceded by boundary
            if (isPrecededByBoundary && data[offset] == 0x40 && (data[offset + 1] >= 0x53 && data[offset + 1] <= 0x57))
                return true;
        }
        else
        {
            // x86: push ebp; mov ebp, esp (55 8B EC)
            if (data[offset] == 0x55 && data[offset + 1] == 0x8B && data[offset + 2] == 0xEC)
                return isPrecededByBoundary;

            // x86: sub esp, imm8 (83 EC xx)
            if (data[offset] == 0x83 && data[offset + 1] == 0xEC && isPrecededByBoundary)
                return true;

            // x86: push ebx; push esi; push edi (53 56 57)
            if (isPrecededByBoundary && data[offset] == 0x53 && data[offset + 1] == 0x56 && data[offset + 2] == 0x57)
                return true;
        }

        return false;
    }

    private static bool IsInExecutableSection(PeImage image, uint rva)
    {
        for (var i = 0; i < image.NumberOfSections; i++)
        {
            var s = image.GetSection(i);
            var size = Math.Max(s.VirtualSize, s.SizeOfRawData);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
            {
                return (s.Characteristics & ScnMemExecute) != 0 || (s.Characteristics & ScnCntCode) != 0;
            }
        }
        return false;
    }

    private static ushort ReadUInt16(byte[] data, int offset) =>
        (ushort)(data[offset] | (data[offset + 1] << 8));

    private static uint ReadUInt32(byte[] data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));

    private static ulong ReadUInt64(byte[] data, int offset) =>
        ReadUInt32(data, offset) | ((ulong)ReadUInt32(data, offset + 4) << 32);
}
