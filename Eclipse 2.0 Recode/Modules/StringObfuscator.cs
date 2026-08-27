using System.Text;

namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// A single obfuscated string change record.
/// </summary>
public readonly record struct StringChange(
    uint Rva,
    string EncodingType,
    string Original,
    string Obfuscated);

/// <summary>
/// Result of the String Obfuscation process.
/// </summary>
public sealed class StringObfuscationResult
{
    public bool IsManagedAssembly { get; set; }
    public int TotalFound { get; set; }
    public int AsciiCount { get; set; }
    public int UnicodeCount { get; set; }
    public uint InjectedStubRva { get; set; }
    public List<StringChange> Changes { get; } = new();
}

/// <summary>
/// Symmetric native string encryptor and loader injector:
/// 1. Finds all safe string literals in data sections (.rdata, .data).
/// 2. Encrypts string bytes in-place using a symmetric XOR cipher.
/// 3. Injects a position-independent decryptor stub into a new PE section (.ecl0).
/// 4. Marks data sections writable so strings can be decrypted in-place at runtime.
/// 5. Redirects AddressOfEntryPoint to the decryptor, which restores strings and jumps to the original OEP.
/// </summary>
public sealed class StringObfuscator
{
    private const string DefaultSectionName = ".ecl0";

    private readonly Random _random;

    public StringObfuscator(Random? random = null)
    {
        _random = random ?? Random.Shared;
    }

    /// <summary>
    /// Applies string encryption and injects the runtime decryptor stub into the PE.
    /// </summary>
    public StringObfuscationResult Apply(PeImage image, string sectionName = DefaultSectionName)
    {
        var result = new StringObfuscationResult();

        // 1. Skip managed .NET assemblies (CLR directory 14)
        var (clrRva, clrSize) = image.GetDataDirectory(14);
        if (clrRva != 0 && clrSize != 0)
        {
            result.IsManagedAssembly = true;
            return result;
        }

        var originalOepRva = image.AddressOfEntryPoint;
        if (originalOepRva == 0)
            return result;

        // Build relocations map to exclude pointers
        var relocMap = RelocationMap.Build(image);
        var scanner = new StringScanner(relocMap);
        var foundStrings = scanner.Scan(image);

        result.TotalFound = foundStrings.Count;
        if (foundStrings.Count == 0)
            return result;

        // Generate a random 16-byte XOR encryption key
        var key = new byte[16];
        _random.NextBytes(key);

        var buffer = image.Buffer;
        var entries = new List<(uint Rva, uint Length)>();

        // Ensure all sections containing target strings are marked writable for runtime in-place decryption
        for (var i = 0; i < image.NumberOfSections; i++)
        {
            var section = image.GetSection(i);
            var sectionStart = section.VirtualAddress;
            var sectionEnd = sectionStart + Math.Max(section.VirtualSize, section.SizeOfRawData);

            if (foundStrings.Any(s => s.Rva >= sectionStart && s.Rva < sectionEnd))
            {
                image.MakeSectionWritable(i);
            }
        }

        // Encrypt all detected strings in-place
        foreach (var item in foundStrings)
        {
            for (var b = 0; b < item.Length; b++)
            {
                var offset = item.FileOffset + b;
                buffer[offset] = StringTableFormat.Transform(buffer[offset], b, key);
            }

            entries.Add((item.Rva, (uint)item.Length));

            if (item.EncodingType == StringEncodingType.Ascii)
            {
                result.AsciiCount++;
                result.Changes.Add(new StringChange(item.Rva, "ASCII", item.OriginalValue, "[Encrypted]"));
            }
            else
            {
                result.UnicodeCount++;
                result.Changes.Add(new StringChange(item.Rva, "Unicode16", item.OriginalValue, "[Encrypted]"));
            }
        }

        var newSectionRva = PeSurgeon.PredictNewSectionVirtualAddress(image);

        // Build native decryptor payload: [Stub Code] + [Metadata Header] + [Key] + [Entries Table]
        var payload = BuildDecryptorPayload(image.Is64Bit, newSectionRva, originalOepRva, key, entries);

        // Inject decryptor section into PE and redirect entry point
        var injectedRva = PeSurgeon.AddSection(image, sectionName, payload, PeSurgeon.RwxCharacteristics);
        image.AddressOfEntryPoint = injectedRva;
        result.InjectedStubRva = injectedRva;

        return result;
    }

    private static byte[] BuildDecryptorPayload(
        bool is64Bit,
        uint newSectionRva,
        uint originalOepRva,
        byte[] key,
        IReadOnlyList<(uint Rva, uint Length)> entries)
    {
        var e = new StubEmitter();

        if (is64Bit)
        {
            // --- x64 Decryptor Stub ---
            // 1. Save all CPU registers and flags
            e.Emit(0x9C);                                                   // pushfq
            e.Emit(0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55);             // push rax, rbx, rcx, rdx, rsi, rdi, rbp
            e.Emit(0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53);       // push r8, r9, r10, r11
            e.Emit(0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57);       // push r12, r13, r14, r15
            e.Emit(0x48, 0x83, 0xEC, 0x28);                               // sub rsp, 28h

            // 2. Get ImageBase from PEB (gs:[60h] -> [rax+10h]) -> store in r12
            e.Emit(0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00); // mov rax, gs:[60h]
            e.Emit(0x4C, 0x8B, 0x60, 0x10);                               // mov r12, [rax+10h] (ImageBase)

            // 3. Locate metadata table
            e.LeaRipRel32(0x48, 0x8D, 0x35, "meta_header");               // lea rsi, [rip + meta_header]

            e.Emit(0x44, 0x8B, 0x06);                                     // mov r8d, [rsi] (count)
            e.Emit(0x44, 0x8B, 0x4E, 0x04);                               // mov r9d, [rsi+4] (keyLength)

            e.Emit(0x45, 0x85, 0xC0);                                     // test r8d, r8d
            e.JccRel32(0x0F, 0x84, "done_decrypt");                       // jz done_decrypt

            e.Emit(0x4C, 0x8D, 0x56, 0x10);                               // lea r10, [rsi+16] (key pointer)
            e.Emit(0x4D, 0x89, 0xD3);                                     // mov r11, r10
            e.Emit(0x4D, 0x01, 0xCB);                                     // add r11, r9 (entries table pointer)

            e.Emit(0x45, 0x31, 0xED);                                     // xor r13d, r13d (entry index = 0)

            e.MarkLabel("entry_loop");
            e.Emit(0x45, 0x39, 0xC5);                                     // cmp r13d, r8d
            e.JccRel32(0x0F, 0x8D, "done_decrypt");                       // jge done_decrypt

            e.Emit(0x43, 0x8B, 0x34, 0xEB);                               // mov esi, [r11 + r13*8] (RVA)
            e.Emit(0x43, 0x8B, 0x6C, 0xEB, 0x04);                         // mov ebp, [r11 + r13*8 + 4] (Length)
            e.Emit(0x49, 0x8D, 0x3C, 0x34);                               // lea rdi, [r12 + rsi] (string VA)

            e.Emit(0x31, 0xC9);                                           // xor ecx, ecx (byte index b = 0)

            e.MarkLabel("byte_loop");
            e.Emit(0x39, 0xE9);                                           // cmp ecx, ebp
            e.JmpRel8(0x7D, "next_entry");                                // jge next_entry

            e.Emit(0x89, 0xC8);                                           // mov eax, ecx
            e.Emit(0x31, 0xD2);                                           // xor edx, edx
            e.Emit(0x41, 0xF7, 0xF1);                                     // div r9d (edx = ecx % keyLength)
            e.Emit(0x41, 0x0F, 0xB6, 0x04, 0x12);                         // movzx eax, byte ptr [r10 + rdx]
            e.Emit(0x89, 0xCA);                                           // mov edx, ecx
            e.Emit(0x81, 0xE2, 0xFF, 0x00, 0x00, 0x00);                   // and edx, 0xFF
            e.Emit(0x31, 0xD0);                                           // xor eax, edx
            e.Emit(0x30, 0x04, 0x0F);                                     // xor byte ptr [rdi + rcx], al

            e.Emit(0xFF, 0xC1);                                           // inc ecx
            e.JmpRel8(0xEB, "byte_loop");

            e.MarkLabel("next_entry");
            e.Emit(0x41, 0xFF, 0xC5);                                     // inc r13d
            e.JmpRel8(0xEB, "entry_loop");

            e.MarkLabel("done_decrypt");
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
            // --- x86 Decryptor Stub ---
            e.Emit(0x9C);                                                 // pushfd
            e.Emit(0x60);                                                 // pushad

            // Get ImageBase from PEB (fs:[30h] -> [eax+08h])
            e.Emit(0x64, 0xA1, 0x30, 0x00, 0x00, 0x00);                   // mov eax, fs:[30h]
            e.Emit(0x8B, 0x58, 0x08);                                     // mov ebx, [eax+08h] (ImageBase)

            // Locate metadata table using delta from anchor
            e.Emit(0xE8, 0x00, 0x00, 0x00, 0x00);                         // call $+5
            e.MarkLabel("anchor_x86");
            e.Emit(0x5E);                                                 // pop esi
            e.LeaDelta32(0x8D, 0xB6, "meta_header", "anchor_x86");         // lea esi, [esi + (meta_header - anchor_x86)]

            e.Emit(0x8B, 0x0E);                                           // mov ecx, [esi] (count)
            e.Emit(0x8B, 0x7E, 0x04);                                     // mov edi, [esi+4] (keyLength)

            e.Emit(0x85, 0xC9);                                           // test ecx, ecx
            e.JccRel32(0x0F, 0x84, "done_decrypt_86");

            e.Emit(0x8D, 0x6E, 0x10);                                     // lea ebp, [esi+16] (key)
            e.Emit(0x8D, 0x74, 0x3D, 0x10);                               // lea esi, [ebp + edi] (entries)

            e.Emit(0x51);                                                 // push ecx (count at [esp])
            e.Emit(0x31, 0xC9);                                           // xor ecx, ecx (entry index)

            e.MarkLabel("entry_loop_86");
            e.Emit(0x3B, 0x0C, 0x24);                                     // cmp ecx, [esp] (count)
            e.JccRel32(0x0F, 0x8D, "pop_done_86");

            e.Emit(0x8B, 0x04, 0xCE);                                     // mov eax, [esi + ecx*8] (RVA)
            e.Emit(0x8B, 0x54, 0xCE, 0x04);                               // mov edx, [esi + ecx*8 + 4] (Length)
            e.Emit(0x01, 0xD8);                                           // add eax, ebx (string VA)

            e.Emit(0x51);                                                 // push ecx (entry index)
            e.Emit(0x52);                                                 // push edx (length)
            e.Emit(0x50);                                                 // push eax (string VA)
            e.Emit(0x31, 0xC9);                                           // xor ecx, ecx (byte index i)

            e.MarkLabel("byte_loop_86");
            e.Emit(0x3B, 0x4C, 0x24, 0x04);                               // cmp ecx, [esp+4] (length)
            e.JmpRel8(0x7D, "next_entry_86");

            e.Emit(0x89, 0xC8);                                           // mov eax, ecx
            e.Emit(0x31, 0xD2);                                           // xor edx, edx
            e.Emit(0xF7, 0xF7);                                           // div edi (edx = i % keyLength)
            e.Emit(0x0F, 0xB6, 0x04, 0x15);                               // movzx eax, byte ptr [ebp + edx]
            e.Emit(0x89, 0xCA);                                           // mov edx, ecx
            e.Emit(0x81, 0xE2, 0xFF, 0x00, 0x00, 0x00);                   // and edx, 0xFF
            e.Emit(0x31, 0xD0);                                           // xor eax, edx
            e.Emit(0x8B, 0x54, 0x24, 0x00);                               // mov edx, [esp] (string VA)
            e.Emit(0x30, 0x04, 0x0A);                                     // xor byte ptr [edx + ecx], al

            e.Emit(0x41);                                                 // inc ecx
            e.JmpRel8(0xEB, "byte_loop_86");

            e.MarkLabel("next_entry_86");
            e.Emit(0x58);                                                 // pop eax (string VA)
            e.Emit(0x5A);                                                 // pop edx (length)
            e.Emit(0x59);                                                 // pop ecx (entry index)
            e.Emit(0x41);                                                 // inc ecx
            e.JmpRel8(0xEB, "entry_loop_86");

            e.MarkLabel("pop_done_86");
            e.Emit(0x59);                                                 // pop ecx (count)

            e.MarkLabel("done_decrypt_86");
            e.Emit(0x61);                                                 // popad
            e.Emit(0x9D);                                                 // popfd

            // Jump to target OEP
            var jumpOffset = e.Position;
            e.Emit(0xE9);
            var rel32 = (int)originalOepRva - (int)(newSectionRva + jumpOffset + 5);
            e.EmitUInt32((uint)rel32);
        }

        // Align metadata on a 16-byte boundary
        while ((e.Position % 16) != 0)
            e.Emit(0x90);

        e.MarkLabel("meta_header");
        e.EmitUInt32((uint)entries.Count);
        e.EmitUInt32((uint)key.Length);
        e.EmitUInt32(originalOepRva);
        e.EmitUInt32(0); // reserved

        e.Emit(key);

        foreach (var (rva, len) in entries)
        {
            e.EmitUInt32(rva);
            e.EmitUInt32(len);
        }

        var totalSize = (int)PeImage.Align((uint)e.Position, 512);
        return e.Build(totalSize < 512 ? 512 : totalSize);
    }
}
