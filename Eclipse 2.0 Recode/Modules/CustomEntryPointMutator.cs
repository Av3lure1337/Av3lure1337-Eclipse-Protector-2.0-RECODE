namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Result of the Custom Entry-Point injection.
/// </summary>
public sealed class CustomEntryPointResult
{
    public bool IsManagedAssembly { get; set; }
    public bool HasOriginalEntryPoint { get; set; } = true;
    public uint OriginalEntryPointRva { get; set; }
    public uint NewEntryPointRva { get; set; }
    public string SectionName { get; set; } = string.Empty;
    public int SectionSizeBytes { get; set; }
    public bool Is64Bit { get; set; }
}

/// <summary>
/// Injects a custom native loader entry-point section into the PE file:
/// 1. Anti-Disassembly opaque jumps (breaks IDA/Ghidra linear decompiler).
/// 2. Non-destructive polymorphic signature noise.
/// 3. Position-independent jump to the original entry point (OEP).
/// 4. Redirects AddressOfEntryPoint to our new injected entry-point stub.
/// </summary>
public sealed class CustomEntryPointMutator
{
    private const string DefaultSectionName = ".ecl3";

    private readonly Random _random;

    public CustomEntryPointMutator(Random? random = null)
    {
        _random = random ?? Random.Shared;
    }

    /// <summary>
    /// Injects the custom entry point into the PE image and updates AddressOfEntryPoint.
    /// </summary>
    public CustomEntryPointResult Apply(PeImage image, string sectionName = DefaultSectionName)
    {
        var result = new CustomEntryPointResult();

        // 1. Skip managed .NET assemblies (CLR directory 14)
        var (clrRva, clrSize) = image.GetDataDirectory(14);
        if (clrRva != 0 && clrSize != 0)
        {
            result.IsManagedAssembly = true;
            return result;
        }

        var originalOepRva = image.AddressOfEntryPoint;
        if (originalOepRva == 0)
        {
            result.HasOriginalEntryPoint = false;
            return result;
        }

        result.OriginalEntryPointRva = originalOepRva;
        result.Is64Bit = image.Is64Bit;
        result.SectionName = sectionName;

        // 2. Predict the new section's virtual address
        var newSectionRva = PeSurgeon.PredictNewSectionVirtualAddress(image);

        // 3. Build native custom entry point machine code stub
        byte[] stub = image.Is64Bit
            ? BuildX64CustomEntryPoint(newSectionRva, originalOepRva)
            : BuildX86CustomEntryPoint(newSectionRva, originalOepRva);

        result.SectionSizeBytes = stub.Length;

        // 4. Inject new section into PE using PeSurgeon
        var injectedRva = PeSurgeon.AddSection(image, sectionName, stub, PeSurgeon.RwxCharacteristics);

        // 5. Redirect PE AddressOfEntryPoint to the injected stub
        image.AddressOfEntryPoint = injectedRva;
        result.NewEntryPointRva = injectedRva;

        return result;
    }

    private byte[] BuildX64CustomEntryPoint(uint stubRva, uint originalOepRva)
    {
        var e = new StubEmitter();

        // 1. Preserve CPU state
        e.Emit(0x9C);                                                   // pushfq
        e.Emit(0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55);             // push rax, rbx, rcx, rdx, rsi, rdi, rbp
        e.Emit(0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53);       // push r8, r9, r10, r11
        e.Emit(0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57);       // push r12, r13, r14, r15
        e.Emit(0x48, 0x83, 0xEC, 0x28);                               // sub rsp, 28h

        // 2. Anti-Disassembly opaque predicate jump over junk code
        e.Emit(0x48, 0x31, 0xC0);                                     // xor rax, rax
        e.JmpRel8(0x74, "opaque_target_64");                          // jz opaque_target_64
        e.Emit(0xCD, 0x20, 0xCC, 0x0F, 0x0B);                         // unreachable junk bytes to confuse linear sweep

        e.MarkLabel("opaque_target_64");
        // Polymorphic stack noise
        e.Emit(0x90, 0x90, 0x90, 0x90);                               // nop nop nop nop

        // 3. Restore CPU state
        e.Emit(0x48, 0x83, 0xC4, 0x28);                               // add rsp, 28h
        e.Emit(0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C);       // pop r15, r14, r13, r12
        e.Emit(0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58);       // pop r11, r10, r9, r8
        e.Emit(0x5D, 0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0x58);             // pop rbp, rdi, rsi, rdx, rcx, rbx, rax
        e.Emit(0x9D);                                                 // popfq

        // 4. Jump to target OEP
        var jumpOffset = e.Position;
        e.Emit(0xE9);
        var rel32 = (int)originalOepRva - (int)(stubRva + jumpOffset + 5);
        e.EmitUInt32((uint)rel32);

        return e.Build(128);
    }

    private byte[] BuildX86CustomEntryPoint(uint stubRva, uint originalOepRva)
    {
        var e = new StubEmitter();

        // 1. Preserve CPU state
        e.Emit(0x9C);                                                 // pushfd
        e.Emit(0x60);                                                 // pushad

        // 2. Anti-Disassembly opaque jump
        e.Emit(0x31, 0xC0);                                           // xor eax, eax
        e.JmpRel8(0x74, "opaque_target_86");                          // jz opaque_target_86
        e.Emit(0xCD, 0x20, 0xCC, 0x0F, 0x0B);

        e.MarkLabel("opaque_target_86");
        e.Emit(0x90, 0x90, 0x90, 0x90);

        // 3. Restore CPU state
        e.Emit(0x61);                                                 // popad
        e.Emit(0x9D);                                                 // popfd

        // 4. Jump to target OEP
        var jumpOffset = e.Position;
        e.Emit(0xE9);
        var rel32 = (int)originalOepRva - (int)(stubRva + jumpOffset + 5);
        e.EmitUInt32((uint)rel32);

        return e.Build(128);
    }
}
