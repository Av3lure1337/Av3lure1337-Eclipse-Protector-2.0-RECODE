using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Eclipse_2._0_Recode.Modules;

namespace Eclipse_2._0_Recode;

public class StubEmitter
{
    private readonly List<byte> _code = new();
    private readonly Dictionary<string, int> _labels = new();
    private readonly List<(int patchOffset, string label, bool is32Bit)> _fixups = new();
    private readonly List<(int patchOffset, string label, string anchorLabel)> _deltaFixups = new();

    public int Position => _code.Count;

    public void Emit(params byte[] bytes) => _code.AddRange(bytes);

    public void EmitUInt32(uint value)
    {
        _code.Add((byte)(value & 0xFF));
        _code.Add((byte)((value >> 8) & 0xFF));
        _code.Add((byte)((value >> 16) & 0xFF));
        _code.Add((byte)((value >> 24) & 0xFF));
    }

    public void MarkLabel(string name)
    {
        _labels[name] = _code.Count;
    }

    public void JmpRel8(byte opcode, string label)
    {
        _code.Add(opcode);
        _fixups.Add((_code.Count, label, false));
        _code.Add(0x00); // 1 byte placeholder
    }

    public void JmpRel32(byte opcode, string label)
    {
        _code.Add(opcode);
        _fixups.Add((_code.Count, label, true));
        EmitUInt32(0); // 4 byte placeholder
    }

    public void JccRel32(byte opcode1, byte opcode2, string label)
    {
        _code.Add(opcode1);
        _code.Add(opcode2);
        _fixups.Add((_code.Count, label, true));
        EmitUInt32(0); // 4 byte placeholder
    }

    public void CallRel32(string label)
    {
        _code.Add(0xE8);
        _fixups.Add((_code.Count, label, true));
        EmitUInt32(0);
    }

    public void LeaRipRel32(byte rex, byte opcode, byte modrm, string label)
    {
        if (rex != 0) _code.Add(rex);
        _code.Add(opcode);
        _code.Add(modrm);
        _fixups.Add((_code.Count, label, true));
        EmitUInt32(0);
    }

    public void LeaDelta32(byte opcode1, byte opcode2, string label, string anchorLabel)
    {
        _code.Add(opcode1);
        _code.Add(opcode2);
        _deltaFixups.Add((_code.Count, label, anchorLabel));
        EmitUInt32(0);
    }

    public byte[] Build(int finalAlignedSize = 1024)
    {
        var result = _code.ToArray();

        // 1. Regular Relative Fixups
        foreach (var (patchOffset, label, is32Bit) in _fixups)
        {
            if (!_labels.TryGetValue(label, out var targetOffset))
                throw new InvalidOperationException($"Undefined label: '{label}'");

            if (is32Bit)
            {
                var rel = targetOffset - (patchOffset + 4);
                result[patchOffset] = (byte)(rel & 0xFF);
                result[patchOffset + 1] = (byte)((rel >> 8) & 0xFF);
                result[patchOffset + 2] = (byte)((rel >> 16) & 0xFF);
                result[patchOffset + 3] = (byte)((rel >> 24) & 0xFF);
            }
            else
            {
                var rel = targetOffset - (patchOffset + 1);
                if (rel < -128 || rel > 127)
                    throw new InvalidOperationException($"Rel8 out of range for label '{label}': {rel}");
                result[patchOffset] = (byte)(sbyte)rel;
            }
        }

        // 2. Delta Offset Fixups
        foreach (var (patchOffset, label, anchorLabel) in _deltaFixups)
        {
            if (!_labels.TryGetValue(label, out var targetOffset))
                throw new InvalidOperationException($"Undefined target label: '{label}'");
            if (!_labels.TryGetValue(anchorLabel, out var anchorOffset))
                throw new InvalidOperationException($"Undefined anchor label: '{anchorLabel}'");

            var delta = targetOffset - anchorOffset;
            result[patchOffset] = (byte)(delta & 0xFF);
            result[patchOffset + 1] = (byte)((delta >> 8) & 0xFF);
            result[patchOffset + 2] = (byte)((delta >> 16) & 0xFF);
            result[patchOffset + 3] = (byte)((delta >> 24) & 0xFF);
        }

        if (finalAlignedSize > result.Length)
        {
            var padded = new byte[finalAlignedSize];
            Array.Copy(result, padded, result.Length);
            for (int i = result.Length; i < finalAlignedSize; i++)
                padded[i] = 0x90; // nop
            return padded;
        }

        return result;
    }
}
