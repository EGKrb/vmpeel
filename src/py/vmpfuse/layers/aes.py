"""AES (FIPS-197) in pure Python - the block encryption only, which the CTR and CFB modes need - for the encrypted
modules of PyInstaller 3.x - 5.x. Checked against FIPS-197 and SP 800-38A's vectors (tests/test_vmpfuse.py)."""

SBOX = [0] * 256


def _init():
    # the S-box from the multiplicative inverse in GF(2^8) and the affine map
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) & 0xFF ^ ((q << 2) | (q >> 6)) & 0xFF ^ ((q << 3) | (q >> 5)) & 0xFF ^ \
            ((q << 4) | (q >> 4)) & 0xFF
        SBOX[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    SBOX[0] = 0x63


_init()


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def expand_key(key):
    nk = len(key) // 4
    if nk not in (4, 6, 8):
        raise ValueError("AES keys are 16, 24 or 32 bytes")
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def encrypt_block(round_keys, block):
    s = [b ^ k for b, k in zip(block, round_keys[0])]
    for r in range(1, len(round_keys)):
        s = [SBOX[b] for b in s]
        # ShiftRows (column-major state: s[c * 4 + row])
        s = [s[((c + row) % 4) * 4 + row] for c in range(4) for row in range(4)]
        if r != len(round_keys) - 1:
            t = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                x = a[0] ^ a[1] ^ a[2] ^ a[3]
                t += [a[i] ^ x ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = t
        s = [b ^ k for b, k in zip(s, round_keys[r])]
    return bytes(s)


def ctr(key, iv, data):
    """CTR mode, a 128-bit big-endian counter from iv (tinyaes's CTR_xcrypt_buffer, SP 800-38A)"""
    rk = expand_key(key)
    counter = int.from_bytes(iv, "big")
    out = bytearray()
    for i in range(0, len(data), 16):
        stream = encrypt_block(rk, counter.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], stream))
        counter = (counter + 1) % (1 << 128)
    return bytes(out)


def cfb8_decrypt(key, iv, data):
    """CFB mode with 8-bit segments (PyCrypto's default CFB)"""
    rk = expand_key(key)
    reg = bytearray(iv)
    out = bytearray()
    for c in data:
        p = encrypt_block(rk, bytes(reg))[0] ^ c
        out.append(p)
        reg = reg[1:] + bytes([c])
    return bytes(out)


def cfb8_encrypt(key, iv, data):
    rk = expand_key(key)
    reg = bytearray(iv)
    out = bytearray()
    for p in data:
        c = encrypt_block(rk, bytes(reg))[0] ^ p
        out.append(c)
        reg = reg[1:] + bytes([c])
    return bytes(out)
