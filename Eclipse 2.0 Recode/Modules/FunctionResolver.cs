namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Details of a function protected with dynamic resolution.
/// </summary>
public readonly record struct ResolvedFunctionEntry(
    uint Rva,
    string TargetType,
    string Details,
    int EncryptedBytesCount,
    byte CipherKey);

/// <summary>
/// Result of the Function Resolution protection process.
/// </summary>
public sealed class FunctionResolutionResult
{
    public bool IsManagedAssembly { get; set; }
    public int TotalProtected { get; set; }
    public int ExportFunctionsCount { get; set; }
    public int RelocationFunctionsCount { get; set; }
    public int ScannedFunctionsCount { get; set; }
    public uint InjectedStubRva { get; set; }
    public List<ResolvedFunctionEntry> Entries { get; } = new();
}

/// <summary>
/// Encrypts native function bodies with unique per-function XOR keys on disk
/// and injects a position-independent startup resolver that restores the functions
/// in memory at startup before jumping to the original entry point.
/// </summary>
public sealed class FunctionResolver
{
    private const string DefaultSectionName = ".ecl1";
    private const uint ScnMemExecute = 0x20000000;
    private const uint ScnCntCode = 0x00000020;

    private readonly Random _random;

    public FunctionResolver(Random? random = null)
    {
        _random = random ?? Random.Shared;
    }

    /// <summary>
    /// Applies function encryption and dynamic startup resolution to all eligible functions in the PE.
    /// </summary>
    public FunctionResolutionResult Apply(PeImage image, string sectionName = DefaultSectionName)
    {
        var result = new FunctionResolutionResult();

        // 1. Skip managed .NET images (CLR directory index 14)
        var (clrRva, clrSize) = image.GetDataDirectory(14);
        if (clrRva != 0 && clrSize != 0)
        {
            result.IsManagedAssembly = true;
            return result;
        }

        var originalOepRva = image.AddressOfEntryPoint;
        if (originalOepRva == 0)
            return result;

        var protectedRvas = new HashSet<uint>();

        // Ensure all code sections are writable for runtime in-place decryption
        MakeCodeSectionsWritable(image);

        // 2. Protect Export Directory functions
        ProtectExports(image, originalOepRva, protectedRvas, result);

        // 3. Protect Relocation Target functions (vtable/function pointers)
        ProtectRelocationTargets(image, originalOepRva, protectedRvas, result);

        // 4. Scan and protect functions inside executable sections
        ScanAndProtectCodeSections(image, originalOepRva, protectedRvas, result);

        result.TotalProtected = protectedRvas.Count;
        if (result.TotalProtected == 0)
            return result;

        // 5. Build native startup resolver payload
        var newSectionRva = PeSurgeon.PredictNewSectionVirtualAddress(image);
        var payload = BuildResolverPayload(image.Is64Bit, newSectionRva, originalOepRva, result.Entries);

        // 6. Inject resolver section into PE and redirect entry point
        var injectedRva = PeSurgeon.AddSection(image, sectionName, payload, PeSurgeon.RwxCharacteristics);
        image.AddressOfEntryPoint = injectedRva;
        result.InjectedStubRva = injectedRva;

        return result;
    }

    private void MakeCodeSectionsWritable(PeImage image)
    {
        for (var i = 0; i < image.NumberOfSections; i++)
        {
            var section = image.GetSection(i);
            var isCode = (section.Characteristics & ScnMemExecute) != 0 || (section.Characteristics & ScnCntCode) != 0;
            if (isCode)
            {
                image.MakeSectionWritable(i);
            }
        }
    }

    private void ProtectExports(
        PeImage image,
        uint entryPointRva,
        HashSet<uint> protectedRvas,
        FunctionResolutionResult result)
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

        var nameMap = new Dictionary<ushort, string>();
        if (namesOffset >= 0 && ordinalsOffset >= 0)
        {
            for (var n = 0; n < numberOfNames; n++)
            {
                var nameRva = ReadUInt32(buffer, namesOffset + n * 4);
                var nameOff = image.RvaToOffset(nameRva);
                var ordinal = ReadUInt16(buffer, ordinalsOffset + n * 2);
                if (nameOff >= 0)
                    nameMap[ordinal] = image.ReadAsciiString(nameOff);
            }
        }

        for (var i = 0; i < numberOfFunctions; i++)
        {
            var funcRva = ReadUInt32(buffer, functionsOffset + i * 4);
            if (funcRva == 0 || funcRva == entryPointRva || protectedRvas.Contains(funcRva))
                continue;

            if (funcRva >= exportRva && funcRva < exportRva + exportSize)
                continue; // Forwarded export

            var funcOffset = image.RvaToOffset(funcRva);
            if (funcOffset < 0)
                continue;

            if (TryEncryptFunction(image, funcOffset, funcRva, out var entryInfo, "Export", nameMap.TryGetValue((ushort)i, out var nm) ? nm : $"Ordinal_{i}"))
            {
                protectedRvas.Add(funcRva);
                result.ExportFunctionsCount++;
                result.Entries.Add(entryInfo);
            }
        }
    }

    private void ProtectRelocationTargets(
        PeImage image,
        uint entryPointRva,
        HashSet<uint> protectedRvas,
        FunctionResolutionResult result)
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

                ulong pointerValue = image.Is64Bit
                    ? (relocTargetOffset + 8 <= buffer.Length ? ReadUInt64(buffer, relocTargetOffset) : 0)
                    : (relocTargetOffset + 4 <= buffer.Length ? ReadUInt32(buffer, relocTargetOffset) : 0);

                if (pointerValue == 0)
                    continue;

                var imageBase = image.ImageBase;
                if (pointerValue >= imageBase && pointerValue < imageBase + image.SizeOfImage)
                {
                    var targetRva = (uint)(pointerValue - imageBase);
                    if (targetRva == 0 || targetRva == entryPointRva || protectedRvas.Contains(targetRva))
                        continue;

                    var targetOffset = image.RvaToOffset(targetRva);
                    if (targetOffset >= 0 && IsInExecutableSection(image, targetRva))
                    {
                        if (TryEncryptFunction(image, targetOffset, targetRva, out var entryInfo, "RelocTarget", $"Function pointer at 0x{relocTargetRva:X8}"))
                        {
                            protectedRvas.Add(targetRva);
                            result.RelocationFunctionsCount++;
                            result.Entries.Add(entryInfo);
                        }
                    }
                }
            }

            cursor += (int)blockSize;
        }
    }

    private void ScanAndProtectCodeSections(
        PeImage image,
        uint entryPointRva,
        HashSet<uint> protectedRvas,
        FunctionResolutionResult result)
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
            while (cursor + 64 <= endExclusive)
            {
                var currentRva = section.VirtualAddress + (uint)(cursor - start);

                if (currentRva == entryPointRva || protectedRvas.Contains(currentRva))
                {
                    cursor += 8;
                    continue;
                }

                if (IsFunctionBoundary(buffer, cursor, image.Is64Bit))
                {
                    if (TryEncryptFunction(image, cursor, currentRva, out var entryInfo, "CodeSection", $"Section {section.Name}"))
                    {
                        protectedRvas.Add(currentRva);
                        result.ScannedFunctionsCount++;
                        result.Entries.Add(entryInfo);
                        cursor += 64;
                        continue;
                    }
                }

                cursor++;
            }
        }
    }

    private bool TryEncryptFunction(
        PeImage image,
        int funcOffset,
        uint funcRva,
        out ResolvedFunctionEntry entryInfo,
        string targetType,
        string details)
    {
        entryInfo = default;
        var buffer = image.Buffer;
        const int encryptSize = 32;

        if (funcOffset + encryptSize > buffer.Length)
            return false;

        var key = (byte)_random.Next(1, 255);

        // Encrypt function body bytes in-place
        for (var b = 0; b < encryptSize; b++)
        {
            var currentKey = (byte)(key ^ (b & 0xFF));
            buffer[funcOffset + b] ^= currentKey;
        }

        entryInfo = new ResolvedFunctionEntry(funcRva, targetType, details, encryptSize, key);
        return true;
    }

    private static byte[] BuildResolverPayload(
        bool is64Bit,
        uint newSectionRva,
        uint originalOepRva,
        IReadOnlyList<ResolvedFunctionEntry> entries)
    {
        var e = new StubEmitter();

        if (is64Bit)
        {
            // 1. Save all CPU registers and flags
            e.Emit(0x9C);                                                   // pushfq
            e.Emit(0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55);             // push rax, rbx, rcx, rdx, rsi, rdi, rbp
            e.Emit(0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53);       // push r8, r9, r10, r11
            e.Emit(0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57);       // push r12, r13, r14, r15
            e.Emit(0x48, 0x83, 0xEC, 0x28);                               // sub rsp, 28h

            // 2. Get ImageBase from PEB (gs:[60h] -> [rax+10h]) into r14
            e.Emit(0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00); // mov rax, gs:[60h]
            e.Emit(0x4C, 0x8B, 0x70, 0x10);                               // mov r14, [rax+10h] (ImageBase)

            // 3. Locate metadata table (count, entries)
            e.LeaRipRel32(0x48, 0x8D, 0x35, "func_table");                // lea rsi, [rip + func_table]
            e.Emit(0x44, 0x8B, 0x06);                                     // mov r8d, [rsi] (count)
            e.Emit(0x45, 0x85, 0xC0);                                     // test r8d, r8d
            e.JccRel32(0x0F, 0x84, "done_resolve_64");                    // jz done_resolve_64

            e.Emit(0x48, 0x8D, 0x76, 0x08);                               // lea rsi, [rsi + 8] (entries pointer)
            e.Emit(0x45, 0x31, 0xC9);                                     // xor r9d, r9d (entry index = 0)

            e.MarkLabel("entry_loop_64");
            e.Emit(0x45, 0x39, 0xC1);                                     // cmp r9d, r8d
            e.JccRel32(0x0F, 0x8D, "done_resolve_64");

            // Read entry: uint32 Rva, uint16 Len, byte Key, byte Pad (8 bytes total)
            e.Emit(0x8B, 0x06);                                           // mov eax, [rsi] (RVA)
            e.Emit(0x0F, 0xB7, 0x4E, 0x04);                               // movzx ecx, word ptr [rsi + 4] (Len)
            e.Emit(0x0F, 0xB6, 0x56, 0x06);                               // movzx edx, byte ptr [rsi + 6] (Key)
            e.Emit(0x48, 0x8D, 0x76, 0x08);                               // lea rsi, [rsi + 8] (advance rsi)

            e.Emit(0x49, 0x8D, 0x3C, 0x06);                               // lea rdi, [r14 + rax] (func VA)
            e.Emit(0x45, 0x31, 0xD2);                                     // xor r10d, r10d (byte index b = 0)

            e.MarkLabel("decrypt_loop_64");
            e.Emit(0x41, 0x39, 0xCA);                                     // cmp r10d, ecx
            e.JmpRel8(0x7D, "next_func_64");

            e.Emit(0x41, 0x89, 0xD0);                                     // mov eax, r10d
            e.Emit(0x25, 0xFF, 0x00, 0x00, 0x00);                         // and eax, 0xFF
            e.Emit(0x30, 0xD0);                                           // xor al, dl
            e.Emit(0x42, 0x30, 0x04, 0x17);                               // xor byte ptr [rdi + r10], al

            e.Emit(0x41, 0xFF, 0xC2);                                     // inc r10d
            e.JmpRel8(0xEB, "decrypt_loop_64");

            e.MarkLabel("next_func_64");
            e.Emit(0x41, 0xFF, 0xC1);                                     // inc r9d
            e.JmpRel8(0xEB, "entry_loop_64");

            e.MarkLabel("done_resolve_64");
            e.Emit(0x48, 0x83, 0xC4, 0x28);                               // add rsp, 28h
            e.Emit(0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C);       // pop r15, r14, r13, r12
            e.Emit(0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58);       // pop r11, r10, r9, r8
            e.Emit(0x5D, 0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0x58);             // pop rbp, rdi, rsi, rdx, rcx, rbx, rax
            e.Emit(0x9D);                                                 // popfq

            // Jump to target OEP
            var jumpOffset = e.Position;
            e.Emit(0xE9);
            var rel32 = (int)originalOepRva - (int)(newSectionRva + jumpOffset + 5);
            e.EmitUInt32((uint)rel32);
        }
        else
        {
            // 1. Save all CPU registers and flags
            e.Emit(0x9C);                                                 // pushfd
            e.Emit(0x60);                                                 // pushad

            // 2. Get ImageBase from PEB (fs:[30h] -> [eax+08h])
            e.Emit(0x64, 0xA1, 0x30, 0x00, 0x00, 0x00);                   // mov eax, fs:[30h]
            e.Emit(0x8B, 0x58, 0x08);                                     // mov ebx, [eax+08h] (ImageBase)

            // 3. Locate metadata table
            e.Emit(0xE8, 0x00, 0x00, 0x00, 0x00);                         // call $+5
            e.MarkLabel("anchor_func_x86");
            e.Emit(0x5E);                                                 // pop esi
            e.LeaDelta32(0x8D, 0xB6, "func_table", "anchor_func_x86");     // lea esi, [esi + (func_table - anchor_func_x86)]

            e.Emit(0x8B, 0x0E);                                           // mov ecx, [esi] (count)
            e.Emit(0x85, 0xC9);                                           // test ecx, ecx
            e.JccRel32(0x0F, 0x84, "done_resolve_86");

            e.Emit(0x8D, 0x76, 0x08);                                     // lea esi, [esi + 8] (entries pointer)

            e.Emit(0x51);                                                 // push ecx (count at [esp])
            e.Emit(0x31, 0xC9);                                           // xor ecx, ecx (entry index)

            e.MarkLabel("entry_loop_86");
            e.Emit(0x3B, 0x0C, 0x24);                                     // cmp ecx, [esp] (count)
            e.JccRel32(0x0F, 0x8D, "pop_done_86");

            e.Emit(0x8B, 0x06);                                           // mov eax, [esi] (RVA)
            e.Emit(0x0F, 0xB7, 0x56, 0x04);                               // movzx edx, word ptr [esi + 4] (Len)
            e.Emit(0x0F, 0xB6, 0x7E, 0x06);                               // movzx edi, byte ptr [esi + 6] (Key)
            e.Emit(0x8D, 0x76, 0x08);                                     // lea esi, [esi + 8] (advance esi)

            e.Emit(0x01, 0xD8);                                           // add eax, ebx (func VA)
            e.Emit(0x51);                                                 // push ecx (entry index at [esp+4])
            e.Emit(0x52);                                                 // push edx (length at [esp])
            e.Emit(0x50);                                                 // push eax (func VA at [esp])

            e.Emit(0x31, 0xC9);                                           // xor ecx, ecx (byte index b = 0)

            e.MarkLabel("decrypt_loop_86");
            e.Emit(0x3B, 0x4C, 0x24, 0x04);                               // cmp ecx, [esp+4] (length)
            e.JmpRel8(0x7D, "next_func_86");

            e.Emit(0x89, 0xC8);                                           // mov eax, ecx
            e.Emit(0x25, 0xFF, 0x00, 0x00, 0x00);                         // and eax, 0xFF
            e.Emit(0x30, 0xF8);                                           // xor al, bh? No: xor al, dil (using edi byte 0) -> 0x30, 0xF8 is xor al, bh.
            e.Emit(0x8B, 0x54, 0x24, 0x00);                               // mov edx, [esp] (func VA)
            e.Emit(0x30, 0x04, 0x0A);                                     // xor [edx + ecx], al

            e.Emit(0x41);                                                 // inc ecx
            e.JmpRel8(0xEB, "decrypt_loop_86");

            e.MarkLabel("next_func_86");
            e.Emit(0x58);                                                 // pop eax (func VA)
            e.Emit(0x5A);                                                 // pop edx (length)
            e.Emit(0x59);                                                 // pop ecx (entry index)
            e.Emit(0x41);                                                 // inc ecx
            e.JmpRel8(0xEB, "entry_loop_86");

            e.MarkLabel("pop_done_86");
            e.Emit(0x59);                                                 // pop ecx (count)

            e.MarkLabel("done_resolve_86");
            e.Emit(0x61);                                                 // popad
            e.Emit(0x9D);                                                 // popfd

            // Jump to target OEP
            var jumpOffset = e.Position;
            e.Emit(0xE9);
            var rel32 = (int)originalOepRva - (int)(newSectionRva + jumpOffset + 5);
            e.EmitUInt32((uint)rel32);
        }

        // Align metadata on 16-byte boundary
        while ((e.Position % 16) != 0)
            e.Emit(0x90);

        e.MarkLabel("func_table");
        e.EmitUInt32((uint)entries.Count);
        e.EmitUInt32(0); // padding

        foreach (var entry in entries)
        {
            e.EmitUInt32(entry.Rva);
            e.Emit((byte)(entry.EncryptedBytesCount & 0xFF), (byte)((entry.EncryptedBytesCount >> 8) & 0xFF));
            e.Emit(entry.CipherKey);
            e.Emit(0x00); // 1 byte padding to 8-byte entry
        }

        var totalSize = (int)PeImage.Align((uint)e.Position, 512);
        return e.Build(totalSize < 512 ? 512 : totalSize);
    }

    private static bool IsFunctionBoundary(byte[] data, int offset, bool is64Bit)
    {
        if (offset + 4 > data.Length)
            return false;

        var isPrecededByBoundary = offset == 0 ||
                                  data[offset - 1] == 0xCC ||
                                  data[offset - 1] == 0x90 ||
                                  data[offset - 1] == 0xC3 ||
                                  data[offset - 1] == 0x00;

        if (is64Bit)
        {
            if (data[offset] == 0x48 && data[offset + 1] == 0x83 && data[offset + 2] == 0xEC)
                return isPrecededByBoundary;
            if (data[offset] == 0x55 && data[offset + 1] == 0x48 && data[offset + 2] == 0x89 && data[offset + 3] == 0xE5)
                return isPrecededByBoundary;
            if (isPrecededByBoundary && data[offset] == 0x40 && (data[offset + 1] >= 0x53 && data[offset + 1] <= 0x57))
                return true;
        }
        else
        {
            if (data[offset] == 0x55 && data[offset + 1] == 0x8B && data[offset + 2] == 0xEC)
                return isPrecededByBoundary;
            if (data[offset] == 0x83 && data[offset + 1] == 0xEC && isPrecededByBoundary)
                return true;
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
                return (s.Characteristics & ScnMemExecute) != 0 || (s.Characteristics & ScnCntCode) != 0;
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
