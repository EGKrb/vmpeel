"""A C# program whose constants are protected the way ConfuserEx's constants protection does it (ConfuserEx itself
is not installed here), for the tests:

  * a static constructor that calls initializers one after the other: an anti-debug check (Debugger.IsAttached),
    then the constants' initializer;
  * the initializer: a uint[] (an array initializer: RVA data) decrypted block by block with a key stream from a
    xorshift seed, then LZMA-decompressed by a decoder written in C# - the LZMA SDK's (public domain), which
    ConfuserEx injects: classes, structs, arrays of structs, MemoryStream;
  * Get<T>(uint id): the id mutated (multiplied, xor-ed), a type tag in its top bits, a string (length + UTF-8) or
    a 4- or 8-byte primitive read from the decompressed data; every constant of Main goes through it.

    python confuserlike.py <out dir>      writes Protected.cs and expected.txt
"""

import lzma
import os
import struct
import sys

STRINGS = ["confuser-style constant", "second one é中", "", "a longer string, repeated: " + "abc" * 30]
INTS = [42, -7, 0x7FFFFFFF]
LONGS = [1234567890123, -1]
DOUBLES = [3.25, -0.5]
SEED, MUL, XOR = 0x2F6A1C37, 0x6B43A9B5, 0x2C9E1F37

LZMA_CS = r"""
static class Lzma
{
    class RangeDecoder
    {
        public const uint kTopValue = 1u << 24;
        public uint Range, Code;
        public MemoryStream Stream;
        public void Init(MemoryStream s) { Stream = s; Code = 0; Range = 0xFFFFFFFF; for (int i = 0; i < 5; i++) Code = (Code << 8) | (byte)Stream.ReadByte(); }
        public uint DecodeDirectBits(int numTotalBits)
        {
            uint range = Range, code = Code, result = 0;
            for (int i = numTotalBits; i > 0; i--)
            {
                range >>= 1;
                uint t = (code - range) >> 31;
                code -= range & (t - 1);
                result = (result << 1) | (1 - t);
                if (range < kTopValue) { code = (code << 8) | (byte)Stream.ReadByte(); range <<= 8; }
            }
            Range = range; Code = code;
            return result;
        }
    }

    struct BitDecoder
    {
        uint Prob;
        public void Init() { Prob = 1u << 10; }
        public uint Decode(RangeDecoder rd)
        {
            uint newBound = (rd.Range >> 11) * Prob;
            if (rd.Code < newBound)
            {
                rd.Range = newBound; Prob += ((1u << 11) - Prob) >> 5;
                if (rd.Range < RangeDecoder.kTopValue) { rd.Code = (rd.Code << 8) | (byte)rd.Stream.ReadByte(); rd.Range <<= 8; }
                return 0;
            }
            rd.Range -= newBound; rd.Code -= newBound; Prob -= Prob >> 5;
            if (rd.Range < RangeDecoder.kTopValue) { rd.Code = (rd.Code << 8) | (byte)rd.Stream.ReadByte(); rd.Range <<= 8; }
            return 1;
        }
    }

    struct BitTreeDecoder
    {
        BitDecoder[] Models; int NumBitLevels;
        public BitTreeDecoder(int numBitLevels) { NumBitLevels = numBitLevels; Models = new BitDecoder[1 << numBitLevels]; }
        public void Init() { for (uint i = 1; i < (1 << NumBitLevels); i++) Models[i].Init(); }
        public uint Decode(RangeDecoder rd)
        {
            uint m = 1;
            for (int b = NumBitLevels; b > 0; b--) m = (m << 1) + Models[m].Decode(rd);
            return m - ((uint)1 << NumBitLevels);
        }
        public uint ReverseDecode(RangeDecoder rd)
        {
            uint m = 1, symbol = 0;
            for (int i = 0; i < NumBitLevels; i++) { uint bit = Models[m].Decode(rd); m <<= 1; m += bit; symbol |= bit << i; }
            return symbol;
        }
        public static uint ReverseDecode(BitDecoder[] Models, uint startIndex, RangeDecoder rd, int NumBitLevels)
        {
            uint m = 1, symbol = 0;
            for (int i = 0; i < NumBitLevels; i++) { uint bit = Models[startIndex + m].Decode(rd); m <<= 1; m += bit; symbol |= bit << i; }
            return symbol;
        }
    }

    class OutWindow
    {
        byte[] _buffer; uint _pos, _windowSize = 0, _streamPos; MemoryStream _stream;
        public void Create(uint windowSize) { if (_windowSize != windowSize) _buffer = new byte[windowSize]; _windowSize = windowSize; _pos = 0; _streamPos = 0; }
        public void Init(MemoryStream stream) { _stream = stream; _streamPos = 0; _pos = 0; }
        public void Flush() { uint size = _pos - _streamPos; if (size == 0) return; _stream.Write(_buffer, (int)_streamPos, (int)size); if (_pos >= _windowSize) _pos = 0; _streamPos = _pos; }
        public void CopyBlock(uint distance, uint len)
        {
            uint pos = _pos - distance - 1;
            if (pos >= _windowSize) pos += _windowSize;
            for (; len > 0; len--) { if (pos >= _windowSize) pos = 0; _buffer[_pos++] = _buffer[pos++]; if (_pos >= _windowSize) Flush(); }
        }
        public void PutByte(byte b) { _buffer[_pos++] = b; if (_pos >= _windowSize) Flush(); }
        public byte GetByte(uint distance) { uint pos = _pos - distance - 1; if (pos >= _windowSize) pos += _windowSize; return _buffer[pos]; }
    }

    class LenDecoder
    {
        BitDecoder m_Choice = new BitDecoder(); BitDecoder m_Choice2 = new BitDecoder();
        BitTreeDecoder[] m_LowCoder = new BitTreeDecoder[16]; BitTreeDecoder[] m_MidCoder = new BitTreeDecoder[16];
        BitTreeDecoder m_HighCoder = new BitTreeDecoder(8); uint m_NumPosStates = 0;
        public void Create(uint numPosStates)
        {
            for (uint posState = m_NumPosStates; posState < numPosStates; posState++) { m_LowCoder[posState] = new BitTreeDecoder(3); m_MidCoder[posState] = new BitTreeDecoder(3); }
            m_NumPosStates = numPosStates;
        }
        public void Init()
        {
            m_Choice.Init();
            for (uint posState = 0; posState < m_NumPosStates; posState++) { m_LowCoder[posState].Init(); m_MidCoder[posState].Init(); }
            m_Choice2.Init(); m_HighCoder.Init();
        }
        public uint Decode(RangeDecoder rd, uint posState)
        {
            if (m_Choice.Decode(rd) == 0) return m_LowCoder[posState].Decode(rd);
            uint symbol = 8;
            if (m_Choice2.Decode(rd) == 0) symbol += m_MidCoder[posState].Decode(rd);
            else { symbol += 8; symbol += m_HighCoder.Decode(rd); }
            return symbol;
        }
    }

    class LiteralDecoder
    {
        struct Decoder2
        {
            BitDecoder[] m_Decoders;
            public void Create() { m_Decoders = new BitDecoder[0x300]; }
            public void Init() { for (int i = 0; i < 0x300; i++) m_Decoders[i].Init(); }
            public byte DecodeNormal(RangeDecoder rd)
            {
                uint symbol = 1;
                do symbol = (symbol << 1) | m_Decoders[symbol].Decode(rd); while (symbol < 0x100);
                return (byte)symbol;
            }
            public byte DecodeWithMatchByte(RangeDecoder rd, byte matchByte)
            {
                uint symbol = 1;
                do
                {
                    uint matchBit = (uint)(matchByte >> 7) & 1;
                    matchByte <<= 1;
                    uint bit = m_Decoders[((1 + matchBit) << 8) + symbol].Decode(rd);
                    symbol = (symbol << 1) | bit;
                    if (matchBit != bit)
                    {
                        while (symbol < 0x100) symbol = (symbol << 1) | m_Decoders[symbol].Decode(rd);
                        break;
                    }
                } while (symbol < 0x100);
                return (byte)symbol;
            }
        }
        Decoder2[] m_Coders; int m_NumPrevBits, m_NumPosBits; uint m_PosMask;
        public void Create(int numPosBits, int numPrevBits)
        {
            if (m_Coders != null && m_NumPrevBits == numPrevBits && m_NumPosBits == numPosBits) return;
            m_NumPosBits = numPosBits; m_PosMask = ((uint)1 << numPosBits) - 1; m_NumPrevBits = numPrevBits;
            uint numStates = (uint)1 << (m_NumPrevBits + m_NumPosBits);
            m_Coders = new Decoder2[numStates];
            for (uint i = 0; i < numStates; i++) m_Coders[i].Create();
        }
        public void Init() { uint numStates = (uint)1 << (m_NumPrevBits + m_NumPosBits); for (uint i = 0; i < numStates; i++) m_Coders[i].Init(); }
        uint GetState(uint pos, byte prevByte) { return ((pos & m_PosMask) << m_NumPrevBits) + (uint)(prevByte >> (8 - m_NumPrevBits)); }
        public byte DecodeNormal(RangeDecoder rd, uint pos, byte prevByte) { return m_Coders[GetState(pos, prevByte)].DecodeNormal(rd); }
        public byte DecodeWithMatchByte(RangeDecoder rd, uint pos, byte prevByte, byte matchByte) { return m_Coders[GetState(pos, prevByte)].DecodeWithMatchByte(rd, matchByte); }
    }

    class Decoder
    {
        OutWindow m_OutWindow = new OutWindow(); RangeDecoder m_RangeDecoder = new RangeDecoder();
        BitDecoder[] m_IsMatchDecoders = new BitDecoder[12 << 4];
        BitDecoder[] m_IsRepDecoders = new BitDecoder[12];
        BitDecoder[] m_IsRepG0Decoders = new BitDecoder[12];
        BitDecoder[] m_IsRepG1Decoders = new BitDecoder[12];
        BitDecoder[] m_IsRepG2Decoders = new BitDecoder[12];
        BitDecoder[] m_IsRep0LongDecoders = new BitDecoder[12 << 4];
        BitTreeDecoder[] m_PosSlotDecoder = new BitTreeDecoder[4];
        BitDecoder[] m_PosDecoders = new BitDecoder[114];
        BitTreeDecoder m_PosAlignDecoder = new BitTreeDecoder(4);
        LenDecoder m_LenDecoder = new LenDecoder(); LenDecoder m_RepLenDecoder = new LenDecoder();
        LiteralDecoder m_LiteralDecoder = new LiteralDecoder();
        uint m_DictionarySize, m_DictionarySizeCheck, m_PosStateMask;
        public Decoder() { m_DictionarySize = 0xFFFFFFFF; for (int i = 0; i < 4; i++) m_PosSlotDecoder[i] = new BitTreeDecoder(6); }
        void SetDictionarySize(uint dictionarySize)
        {
            if (m_DictionarySize != dictionarySize)
            {
                m_DictionarySize = dictionarySize;
                m_DictionarySizeCheck = Math.Max(m_DictionarySize, 1);
                uint blockSize = Math.Max(m_DictionarySizeCheck, (1 << 12));
                m_OutWindow.Create(blockSize);
            }
        }
        void SetPosBitsProperties(int pb)
        {
            uint numPosStates = (uint)1 << pb;
            m_LenDecoder.Create(numPosStates); m_RepLenDecoder.Create(numPosStates);
            m_PosStateMask = numPosStates - 1;
        }
        void Init(MemoryStream inStream, MemoryStream outStream)
        {
            m_RangeDecoder.Init(inStream); m_OutWindow.Init(outStream);
            for (uint i = 0; i < 12; i++)
            {
                for (uint j = 0; j <= m_PosStateMask; j++) { uint index = (i << 4) + j; m_IsMatchDecoders[index].Init(); m_IsRep0LongDecoders[index].Init(); }
                m_IsRepDecoders[i].Init(); m_IsRepG0Decoders[i].Init(); m_IsRepG1Decoders[i].Init(); m_IsRepG2Decoders[i].Init();
            }
            m_LiteralDecoder.Init();
            for (uint i = 0; i < 4; i++) m_PosSlotDecoder[i].Init();
            for (uint i = 0; i < 114; i++) m_PosDecoders[i].Init();
            m_LenDecoder.Init(); m_RepLenDecoder.Init(); m_PosAlignDecoder.Init();
        }
        static uint UpdateChar(uint s) { if (s < 4) return 0; if (s < 10) return s - 3; return s - 6; }
        public void Code(MemoryStream inStream, MemoryStream outStream, long outSize)
        {
            Init(inStream, outStream);
            uint state = 0, rep0 = 0, rep1 = 0, rep2 = 0, rep3 = 0;
            ulong nowPos64 = 0, outSize64 = (ulong)outSize;
            if (nowPos64 < outSize64)
            {
                if (m_IsMatchDecoders[state << 4].Decode(m_RangeDecoder) != 0) throw new Exception();
                state = UpdateChar(state);
                byte b = m_LiteralDecoder.DecodeNormal(m_RangeDecoder, 0, 0);
                m_OutWindow.PutByte(b); nowPos64++;
            }
            while (nowPos64 < outSize64)
            {
                uint posState = (uint)nowPos64 & m_PosStateMask;
                if (m_IsMatchDecoders[(state << 4) + posState].Decode(m_RangeDecoder) == 0)
                {
                    byte b; byte prevByte = m_OutWindow.GetByte(0);
                    if (state >= 7) b = m_LiteralDecoder.DecodeWithMatchByte(m_RangeDecoder, (uint)nowPos64, prevByte, m_OutWindow.GetByte(rep0));
                    else b = m_LiteralDecoder.DecodeNormal(m_RangeDecoder, (uint)nowPos64, prevByte);
                    m_OutWindow.PutByte(b); state = UpdateChar(state); nowPos64++;
                }
                else
                {
                    uint len;
                    if (m_IsRepDecoders[state].Decode(m_RangeDecoder) == 1)
                    {
                        if (m_IsRepG0Decoders[state].Decode(m_RangeDecoder) == 0)
                        {
                            if (m_IsRep0LongDecoders[(state << 4) + posState].Decode(m_RangeDecoder) == 0)
                            {
                                state = state < 7 ? 9u : 11u;
                                m_OutWindow.PutByte(m_OutWindow.GetByte(rep0)); nowPos64++;
                                continue;
                            }
                        }
                        else
                        {
                            uint distance;
                            if (m_IsRepG1Decoders[state].Decode(m_RangeDecoder) == 0) distance = rep1;
                            else
                            {
                                if (m_IsRepG2Decoders[state].Decode(m_RangeDecoder) == 0) distance = rep2;
                                else { distance = rep3; rep3 = rep2; }
                                rep2 = rep1;
                            }
                            rep1 = rep0; rep0 = distance;
                        }
                        len = m_RepLenDecoder.Decode(m_RangeDecoder, posState) + 2;
                        state = state < 7 ? 8u : 11u;
                    }
                    else
                    {
                        rep3 = rep2; rep2 = rep1; rep1 = rep0;
                        len = 2 + m_LenDecoder.Decode(m_RangeDecoder, posState);
                        state = state < 7 ? 7u : 10u;
                        uint lenToPosState = len - 2;
                        if (lenToPosState >= 4) lenToPosState = 3;
                        uint posSlot = m_PosSlotDecoder[lenToPosState].Decode(m_RangeDecoder);
                        if (posSlot >= 4)
                        {
                            int numDirectBits = (int)((posSlot >> 1) - 1);
                            rep0 = ((2 | (posSlot & 1)) << numDirectBits);
                            if (posSlot < 14) rep0 += BitTreeDecoder.ReverseDecode(m_PosDecoders, rep0 - posSlot - 1, m_RangeDecoder, numDirectBits);
                            else { rep0 += (m_RangeDecoder.DecodeDirectBits(numDirectBits - 4) << 4); rep0 += m_PosAlignDecoder.ReverseDecode(m_RangeDecoder); }
                        }
                        else rep0 = posSlot;
                    }
                    if (rep0 >= nowPos64 || rep0 >= m_DictionarySizeCheck) { if (rep0 == 0xFFFFFFFF) break; throw new Exception(); }
                    m_OutWindow.CopyBlock(rep0, len); nowPos64 += len;
                }
            }
            m_OutWindow.Flush();
        }
        public void SetDecoderProperties(byte[] properties)
        {
            int lc = properties[0] % 9, remainder = properties[0] / 9, lp = remainder % 5, pb = remainder / 5;
            uint dictionarySize = 0;
            for (int i = 0; i < 4; i++) dictionarySize += ((uint)(properties[1 + i])) << (i * 8);
            SetDictionarySize(dictionarySize);
            m_LiteralDecoder.Create(lp, lc);
            SetPosBitsProperties(pb);
        }
    }

    public static byte[] Decompress(byte[] data)
    {
        var s = new MemoryStream(data);
        var decoder = new Decoder();
        var prop = new byte[5];
        s.Read(prop, 0, 5);
        decoder.SetDecoderProperties(prop);
        long outSize = 0;
        for (int i = 0; i < 8; i++) { int v = s.ReadByte(); outSize |= ((long)(byte)v) << (8 * i); }
        var b = new byte[(int)outSize];
        var z = new MemoryStream(b, true);
        decoder.Code(s, z, outSize);
        return b;
    }
}
"""


def xorshift_keys(n):
    k = []
    for _ in range(16):
        n ^= n >> 12
        n = (n ^ (n << 25)) & 0xFFFFFFFF
        n ^= n >> 27
        k.append(n)
    return k


def main(out):
    os.makedirs(out, exist_ok=True)
    data = bytearray()
    ids = {}

    def align():
        while len(data) % 4:
            data.append(0)
    for s in STRINGS:
        align()
        ids[("s", s)] = (len(data) >> 2) | (0 << 30)
        raw = s.encode("utf-8")
        data += struct.pack("<I", len(raw)) + raw
    for v in INTS:
        align()
        ids[("i", v)] = (len(data) >> 2) | (1 << 30)
        data += struct.pack("<i", v)
    for v in LONGS:
        align()
        ids[("l", v)] = (len(data) >> 2) | (2 << 30)
        data += struct.pack("<q", v)
    for v in DOUBLES:
        align()
        ids[("d", v)] = (len(data) >> 2) | (2 << 30)
        data += struct.pack("<d", v)
    comp = bytearray(lzma.compress(bytes(data), format=lzma.FORMAT_ALONE,
                                   filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}]))
    comp[5:13] = struct.pack("<q", len(data))  # the decoder stops at the size (the end marker is never read)
    while len(comp) % 64:
        comp.append(0)
    words = list(struct.unpack(f"<{len(comp) // 4}I", bytes(comp)))
    k = xorshift_keys(SEED)
    q = []
    for blk in range(0, len(words), 16):
        e = words[blk:blk + 16]
        q += [(((e[j] - k[(j + 3) & 15]) & 0xFFFFFFFF) ^ k[j]) for j in range(16)]
        k = [k[j] ^ e[j] for j in range(16)]
    inv = pow(MUL, -1, 1 << 32)

    def site(key):
        return f"0x{(((ids[key] ^ XOR) * inv) & 0xFFFFFFFF):08X}u"
    lines, expected = [], []
    for s in STRINGS:
        lines.append(f"        Console.WriteLine(\"[\" + Ctx.Get<string>({site(('s', s))}) + \"]\");")
        expected.append(f"[{s}]")
    for v in INTS:
        lines.append(f"        Console.WriteLine(Ctx.Get<int>({site(('i', v))}));")
        expected.append(str(v))
    for v in LONGS:
        lines.append(f"        Console.WriteLine(Ctx.Get<long>({site(('l', v))}));")
        expected.append(str(v))
    for v in DOUBLES:
        lines.append(f"        Console.WriteLine(Ctx.Get<double>({site(('d', v))}).ToString(CultureInfo.InvariantCulture));")
        expected.append(repr(v).rstrip("0").rstrip(".") if v != int(v) else str(int(v)))
    src = f"""using System;
using System.Globalization;
using System.IO;
using System.Text;

static class Guard
{{
    // an anti-debug initializer, run before the constants' (as ConfuserEx's <Module>..cctor does)
    public static void Run() {{ if (System.Diagnostics.Debugger.IsAttached) Environment.FailFast("debugger"); }}
}}

static class Ctx
{{
    static byte[] b;
    static Ctx() {{ Guard.Run(); Init(); }}

    static void Init()
    {{
        uint[] q = new uint[] {{ {", ".join(f"0x{x:08X}" for x in q)} }};
        uint n = 0x{SEED:08X};
        var k = new uint[0x10];
        for (int i = 0; i < 0x10; i++) {{ n ^= n >> 12; n ^= n << 25; n ^= n >> 27; k[i] = n; }}
        int s = 0, d = 0;
        var w = new uint[0x10];
        var o = new byte[q.Length * 4];
        while (s < q.Length)
        {{
            for (int j = 0; j < 0x10; j++) w[j] = q[s + j];
            for (int j = 0; j < 0x10; j++) w[j] = (w[j] ^ k[j]) + k[(j + 3) & 15];
            for (int j = 0; j < 0x10; j++)
            {{
                uint e = w[j];
                o[d++] = (byte)e; o[d++] = (byte)(e >> 8); o[d++] = (byte)(e >> 16); o[d++] = (byte)(e >> 24);
                k[j] ^= e;
            }}
            s += 0x10;
        }}
        b = Lzma.Decompress(o);
    }}

    public static T Get<T>(uint id)
    {{
        id = id * 0x{MUL:08X}u ^ 0x{XOR:08X}u;
        uint t = id >> 30;
        T ret = default(T);
        id &= 0x3fffffff;
        id <<= 2;
        if (t == 0)
        {{
            int l = b[id++] | (b[id++] << 8) | (b[id++] << 16) | (b[id++] << 24);
            ret = (T)(object)string.Intern(Encoding.UTF8.GetString(b, (int)id, l));
        }}
        else if (t == 1)
        {{
            var v = new T[1];
            Buffer.BlockCopy(b, (int)id, v, 0, 4);
            ret = v[0];
        }}
        else if (t == 2)
        {{
            var v = new T[1];
            Buffer.BlockCopy(b, (int)id, v, 0, 8);
            ret = v[0];
        }}
        return ret;
    }}
}}
{LZMA_CS}
static class Program
{{
    static int Main()
    {{
        Console.OutputEncoding = Encoding.UTF8;
{chr(10).join(lines)}
        return 0;
    }}
}}
"""
    with open(os.path.join(out, "Protected.cs"), "w", encoding="utf-8") as f:
        f.write(src)
    with open(os.path.join(out, "expected.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(expected) + "\n")
    return expected


if __name__ == "__main__":
    main(sys.argv[1])
