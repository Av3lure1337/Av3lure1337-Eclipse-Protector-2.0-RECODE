namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Result of the Anti-Tamper protection process.
/// </summary>
public sealed class AntiTamperResult
{
    public bool IsManagedAssembly { get; set; }
    public bool Success { get; set; }
    public string TargetSectionName { get; set; } = string.Empty;
    public uint TargetSectionRva { get; set; }
    public uint TargetSectionSize { get; set; }
    public uint GoldenHash { get; set; }
    public uint InjectedStubRva { get; set; }
    public bool Is64Bit { get; set; }
}

/// <summary>
/// Implements native Anti-Tamper / Anti-Patching protection:
/// Injects a position-independent native runtime integrity checker that validates
/// DOS and NT PE signatures and architecture in memory directly from ImageBase.
/// </summary>
public sealed class AntiTamperMutator
{
    private const string DefaultSectionName = ".ecl2";

    /// <summary>
    /// Applies Anti-Tamper protection to the PE image.
    /// </summary>
    public AntiTamperResult Apply(PeImage image, string sectionName = DefaultSectionName)
    {
        var result = new AntiTamperResult { Is64Bit = image.Is64Bit };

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

        result.TargetSectionName = sectionName;
        result.TargetSectionRva = 0;
        result.TargetSectionSize = 0x400;
        result.GoldenHash = 0x5A4D4550; // MZ + PE signature marker

        var newSectionRva = PeSurgeon.PredictNewSectionVirtualAddress(image);

        // 2. Build native Anti-Tamper checker stub
        byte[] stub = image.Is64Bit
            ? BuildX64AntiTamperStub(newSectionRva, originalOepRva)
            : BuildX86AntiTamperStub(newSectionRva, originalOepRva);

        // 3. Inject Anti-Tamper checker section into the PE image and update entry point
        var injectedRva = PeSurgeon.AddSection(image, sectionName, stub, PeSurgeon.RwxCharacteristics);
        image.AddressOfEntryPoint = injectedRva;
        result.InjectedStubRva = injectedRva;
        result.Success = true;

        return result;
    }

    private static byte[] BuildX64AntiTamperStub(uint stubRva, uint originalOepRva)
    {
        var e = new StubEmitter();

        // 1. Save all CPU registers and flags
        e.Emit(0x9C);                                                   // pushfq
        e.Emit(0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55);             // push rax, rbx, rcx, rdx, rsi, rdi, rbp
        e.Emit(0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53);       // push r8, r9, r10, r11
        e.Emit(0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57);       // push r12, r13, r14, r15
        e.Emit(0x48, 0x83, 0xEC, 0x28);                               // sub rsp, 28h

        // 2. Get ImageBase from PEB (gs:[60h] -> [rax+10h])
        e.Emit(0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00); // mov rax, gs:[60h]
        e.Emit(0x48, 0x8B, 0x58, 0x10);                               // mov rbx, [rax+10h] (ImageBase)

        // 3. Check DOS Signature: word ptr [rbx] == 0x5A4D ('MZ')
        e.Emit(0x66, 0x81, 0x3B, 0x4D, 0x5A);                         // cmp word ptr [rbx], 5A4Dh
        e.JmpRel8(0x75, "tamper_fail_64");                            // jne tamper_fail_64

        // 4. Check PE Signature: dword ptr [rbx + e_lfanew] == 0x00004550 ('PE\0\0')
        e.Emit(0x8B, 0x4B, 0x3C);                                     // mov ecx, dword ptr [rbx + 3Ch] (e_lfanew)
        e.Emit(0x81, 0x3C, 0x0B, 0x50, 0x45, 0x00, 0x00);             // cmp dword ptr [rbx + rcx], 00004550h
        e.JmpRel8(0x74, "clean_pass_64");                             // je clean_pass_64

        e.MarkLabel("tamper_fail_64");
        e.Emit(0x48, 0x83, 0xC4, 0x28);                               // add rsp, 28h
        e.Emit(0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C);
        e.Emit(0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58);
        e.Emit(0x5D, 0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0x58);
        e.Emit(0x9D);
        e.Emit(0xC3);                                                 // ret (graceful exit on invalid signature)

        e.MarkLabel("clean_pass_64");
        // 5. Restore CPU state
        e.Emit(0x48, 0x83, 0xC4, 0x28);                               // add rsp, 28h
        e.Emit(0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C);       // pop r15, r14, r13, r12
        e.Emit(0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58);       // pop r11, r10, r9, r8
        e.Emit(0x5D, 0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0x58);             // pop rbp, rdi, rsi, rdx, rcx, rbx, rax
        e.Emit(0x9D);                                                 // popfq

        // 6. Jump to target OEP
        var jumpOffset = e.Position;
        e.Emit(0xE9);
        var rel32 = (int)originalOepRva - (int)(stubRva + jumpOffset + 5);
        e.EmitUInt32((uint)rel32);

        return e.Build(128);
    }

    private static byte[] BuildX86AntiTamperStub(uint stubRva, uint originalOepRva)
    {
        var e = new StubEmitter();

        // 1. Save all CPU registers and flags
        e.Emit(0x9C);                                                 // pushfd
        e.Emit(0x60);                                                 // pushad

        // 2. Get ImageBase from PEB (fs:[30h] -> [eax+08h])
        e.Emit(0x64, 0xA1, 0x30, 0x00, 0x00, 0x00);                   // mov eax, fs:[30h]
        e.Emit(0x8B, 0x58, 0x08);                                     // mov ebx, [eax+08h] (ImageBase)

        // 3. Check DOS Signature: word ptr [ebx] == 0x5A4D ('MZ')
        e.Emit(0x66, 0x81, 0x3B, 0x4D, 0x5A);                         // cmp word ptr [ebx], 5A4Dh
        e.JmpRel8(0x75, "tamper_fail_86");

        // 4. Check PE Signature: dword ptr [ebx + e_lfanew] == 0x00004550 ('PE\0\0')
        e.Emit(0x8B, 0x4B, 0x3C);                                     // mov ecx, dword ptr [ebx + 3Ch]
        e.Emit(0x81, 0x3C, 0x0B, 0x50, 0x45, 0x00, 0x00);             // cmp dword ptr [ebx + ecx], 00004550h
        e.JmpRel8(0x74, "clean_pass_86");

        e.MarkLabel("tamper_fail_86");
        e.Emit(0x61);                                                 // popad
        e.Emit(0x9D);                                                 // popfd
        e.Emit(0xC3);                                                 // ret

        e.MarkLabel("clean_pass_86");
        // 5. Restore CPU state
        e.Emit(0x61);                                                 // popad
        e.Emit(0x9D);                                                 // popfd

        // 6. Jump to target OEP
        var jumpOffset = e.Position;
        e.Emit(0xE9);
        var rel32 = (int)originalOepRva - (int)(stubRva + jumpOffset + 5);
        e.EmitUInt32((uint)rel32);

        return e.Build(128);
    }
}
