"""A toy packer for vmp-fusion's tests: it gives the unpackers a packed program made here, not by a third party.

    python xorpack.py <in.exe> <out.exe> [key]

The first executable section is XORed (a key that advances by 7 per byte) and made writable; a new last section
holds the stub that the entry point now runs: it XORs the section back and jumps to the original entry point. The
image keeps its imports and loses ASLR (the stub of the x86 build uses absolute addresses). x86 and x64.
"""

import struct
import sys


def align(v, a):
    return (v + a - 1) & ~(a - 1)


def pack(data, key=0x5A):
    img = bytearray(data)
    nt = struct.unpack_from("<I", img, 0x3C)[0]
    nsec, = struct.unpack_from("<H", img, nt + 6)
    optsize, = struct.unpack_from("<H", img, nt + 20)
    opt = nt + 24
    pe64 = struct.unpack_from("<H", img, opt)[0] == 0x20B
    entry, = struct.unpack_from("<I", img, opt + 16)
    image_base = struct.unpack_from("<Q", img, opt + 24)[0] if pe64 else struct.unpack_from("<I", img, opt + 28)[0]
    salign, falign = struct.unpack_from("<II", img, opt + 32)
    sh = opt + optsize
    secs = [list(struct.unpack_from("<8sIIIIIIHHI", img, sh + 40 * i)) for i in range(nsec)]
    # the code section: XORed in the file
    ci = next(i for i, s in enumerate(secs) if s[9] & 0x20000000)
    code = secs[ci]
    c_rva, c_raw, c_rawsize = code[2], code[4], code[3]
    k = key
    for i in range(c_rawsize):
        img[c_raw + i] ^= k
        k = (k + 7) & 0xFF
    code[9] |= 0x80000000  # writable
    struct.pack_into("<8sIIIIIIHHI", img, sh + 40 * ci, *code)

    # the stub's section
    last = secs[-1]
    rva = align(last[2] + max(last[1], last[3]), salign)
    if pe64:
        stub = bytearray(b"\x48\x8D\x35\0\0\0\0"          # lea rsi, [rip + text]
                         + b"\xB9" + struct.pack("<I", c_rawsize)  # mov ecx, size
                         + b"\xB2" + bytes([key])         # mov dl, key
                         + b"\x30\x16\x80\xC2\x07\x48\xFF\xC6\xFF\xC9\x75\xF4"  # xor [rsi],dl; add dl,7; inc rsi; dec ecx; jnz
                         + b"\xE9\0\0\0\0")               # jmp oep
        struct.pack_into("<i", stub, 3, c_rva - (rva + 7))
    else:
        stub = bytearray(b"\xBE" + struct.pack("<I", image_base + c_rva)  # mov esi, text
                         + b"\xB9" + struct.pack("<I", c_rawsize)
                         + b"\xB2" + bytes([key])
                         + b"\x30\x16\x80\xC2\x07\x46\x49\x75\xF7"  # xor [esi],dl; add dl,7; inc esi; dec ecx; jnz
                         + b"\xE9\0\0\0\0")
    struct.pack_into("<i", stub, len(stub) - 4, entry - (rva + len(stub)))
    raw = align(len(img), falign)
    img += b"\0" * (raw - len(img))
    rawsize = align(len(stub), falign)
    img += bytes(stub) + b"\0" * (rawsize - len(stub))
    if sh + 40 * (nsec + 1) > secs[0][4]:
        raise SystemExit("no room for one more section header")
    struct.pack_into("<8sIIIIIIHHI", img, sh + 40 * nsec, b".xpk\0\0\0\0", len(stub), rva, rawsize, raw, 0, 0, 0, 0,
                     0x60000020)
    struct.pack_into("<H", img, nt + 6, nsec + 1)
    struct.pack_into("<I", img, opt + 16, rva)                       # entry: the stub
    struct.pack_into("<I", img, opt + 56, align(rva + len(stub), salign))  # SizeOfImage
    dllch_off = opt + 70
    struct.pack_into("<H", img, dllch_off, struct.unpack_from("<H", img, dllch_off)[0] & ~0x40)  # no ASLR
    struct.pack_into("<I", img, opt + 64, 0)  # checksum
    return bytes(img)


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    key = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x5A
    with open(src, "rb") as f:
        out = pack(f.read(), key)
    with open(dst, "wb") as f:
        f.write(out)
