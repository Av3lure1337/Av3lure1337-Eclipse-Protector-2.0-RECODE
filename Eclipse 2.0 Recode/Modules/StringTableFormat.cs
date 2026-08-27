namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Shared on-disk / in-memory layout of the injected string-obfuscation blob.
/// The C# builder and the native decryptor stub MUST agree on this layout.
///
/// New section (.ecl0) layout:
///   [ stub machine code ......................... StubSize bytes ]
///   [ HEADER ]
///       uint32 count            ; number of encrypted strings
///       uint32 keyLength        ; length of the key in bytes
///       uint32 oepRva           ; original entry point RVA (stub jumps here)
///       uint32 reserved         ; 0 (padding / future use)
///   [ KEY ]  keyLength bytes
///   [ ENTRIES ]  count * 8 bytes:
///       uint32 stringRva        ; RVA of the string's first byte
///       uint32 stringLength     ; length in bytes (no null terminator)
///
/// The stub is placed at the very start of the section so the entry point can
/// jump straight to it. It computes the runtime image base from its own address
/// and the section RVA, then decrypts every entry in place with:
///     plain[i] = cipher[i] XOR key[i % keyLength] XOR (i AND 0xFF)
/// Finally it jumps to (imageBase + oepRva).
/// </summary>
public static class StringTableFormat
{
    public const int HeaderSize = 16;      // 4 uint32 fields
    public const int EntrySize = 8;        // rva(4) + length(4)

    /// <summary>Per-byte cipher used by both encryptor and stub.</summary>
    public static byte Transform(byte value, int index, byte[] key) =>
        (byte)(value ^ key[index % key.Length] ^ (index & 0xFF));
}
