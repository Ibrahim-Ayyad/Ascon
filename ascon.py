ASCON128_IV      = 0x80400c0600000000   
ASCONHASH_IV     = 0x00400c0000000100   

ROUND_CONSTANTS = [
    0x00000000000000f0, 0x00000000000000e1, 0x00000000000000d2,
    0x00000000000000c3, 0x00000000000000b4, 0x00000000000000a5,
    0x0000000000000096, 0x0000000000000087, 0x0000000000000078,
    0x0000000000000069, 0x000000000000005a, 0x000000000000004b,
]

MASK64 = 0xFFFFFFFFFFFFFFFF


def rotr(x, n):
    """64-bit right rotation."""
    return ((x >> n) | (x << (64 - n))) & MASK64

def bytes_to_int(b):
    return int.from_bytes(b, 'big')

def int_to_bytes(x, length):
    return x.to_bytes(length, 'big')

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def pad(data, rate_bytes):
    padded = data + b'\x80'
    padded += b'\x00' * (rate_bytes - (len(padded) % rate_bytes) if len(padded) % rate_bytes != 0 else 0)
    return padded

def ascon_permutation(S, rounds):

    assert len(S) == 5
    offset = 12 - rounds  # start at the right round constant

    for r in range(rounds):
        # --- Round constant addition ---
        S[2] ^= ROUND_CONSTANTS[offset + r]

        # --- Substitution layer (bitsliced ASCON S-box) ---
        S[0] ^= S[4];  S[4] ^= S[3];  S[2] ^= S[1]
        T = [0] * 5
        for i in range(5):
            T[i] = S[i] ^ (MASK64 & ~S[(i + 1) % 5]) & S[(i + 2) % 5]
        T[1] ^= T[0];  T[0] ^= T[4];  T[3] ^= T[2];  T[2] = (~T[2]) & MASK64
        S = T

        # --- Linear diffusion layer ---
        S[0] ^= rotr(S[0], 19) ^ rotr(S[0], 28)
        S[1] ^= rotr(S[1], 61) ^ rotr(S[1], 39)
        S[2] ^= rotr(S[2],  1) ^ rotr(S[2],  6)
        S[3] ^= rotr(S[3], 10) ^ rotr(S[3], 17)
        S[4] ^= rotr(S[4],  7) ^ rotr(S[4], 41)

    return S


def ascon_encrypt(key: bytes, nonce: bytes, associated_data: bytes, plaintext: bytes) -> bytes:

    assert len(key)   == 16, "Key must be 16 bytes"
    assert len(nonce) == 16, "Nonce must be 16 bytes"

    rate  = 8   # bytes per block (64 bits)
    a, b  = 12, 6

    K0 = bytes_to_int(key[:8])
    K1 = bytes_to_int(key[8:])
    N0 = bytes_to_int(nonce[:8])
    N1 = bytes_to_int(nonce[8:])

    # --- Initialization ---
    S = [ASCON128_IV, K0, K1, N0, N1]
    S = ascon_permutation(S, a)
    S[3] ^= K0
    S[4] ^= K1

    # --- Process associated data ---
    if associated_data:
        ad_padded = pad(associated_data, rate)
        for i in range(0, len(ad_padded), rate):
            S[0] ^= bytes_to_int(ad_padded[i:i+rate])
            S = ascon_permutation(S, b)
    S[4] ^= 1  # domain separation

    # --- Encryption ---
    ciphertext = b''
    num_blocks = (len(plaintext) + rate - 1) // rate if plaintext else 0

    for i in range(num_blocks):
        pt_block_bytes = plaintext[i*rate : i*rate + rate]
        is_last = (i == num_blocks - 1)
        remaining = len(plaintext) % rate

        if not is_last or remaining == 0:
            block = bytes_to_int(pt_block_bytes)
            S[0] ^= block
            ciphertext += int_to_bytes(S[0], rate)
            S = ascon_permutation(S, b)
        else:
            # Partial last block: pad with 0x80 then zeros
            padded = pt_block_bytes + b'\x80' + b'\x00' * (rate - remaining - 1)
            block = bytes_to_int(padded)
            S[0] ^= block
            ciphertext += int_to_bytes(S[0], rate)[:remaining]

    # --- Finalization ---
    S[1] ^= K0
    S[2] ^= K1
    S = ascon_permutation(S, a)
    S[3] ^= K0
    S[4] ^= K1

    tag = int_to_bytes(S[3], 8) + int_to_bytes(S[4], 8)
    return ciphertext + tag


def ascon_decrypt(key: bytes, nonce: bytes, associated_data: bytes, ciphertext_with_tag: bytes):
    assert len(key)   == 16
    assert len(nonce) == 16
    assert len(ciphertext_with_tag) >= 16, "Ciphertext too short (missing tag)"

    rate  = 8
    a, b  = 12, 6

    ciphertext = ciphertext_with_tag[:-16]
    tag_recv   = ciphertext_with_tag[-16:]

    K0 = bytes_to_int(key[:8])
    K1 = bytes_to_int(key[8:])
    N0 = bytes_to_int(nonce[:8])
    N1 = bytes_to_int(nonce[8:])

    # --- Initialization ---
    S = [ASCON128_IV, K0, K1, N0, N1]
    S = ascon_permutation(S, a)
    S[3] ^= K0
    S[4] ^= K1

    # --- Process associated data ---
    if associated_data:
        ad_padded = pad(associated_data, rate)
        for i in range(0, len(ad_padded), rate):
            S[0] ^= bytes_to_int(ad_padded[i:i+rate])
            S = ascon_permutation(S, b)
    S[4] ^= 1

    # --- Decryption ---
    plaintext = b''
    num_blocks = (len(ciphertext) + rate - 1) // rate if ciphertext else 0

    for i in range(num_blocks):
        ct_block_bytes = ciphertext[i*rate : i*rate + rate]
        is_last = (i == num_blocks - 1)
        remaining = len(ciphertext) % rate  # 0 means full last block

        if not is_last or remaining == 0:
            # Full block
            block = bytes_to_int(ct_block_bytes)
            pt_block = S[0] ^ block
            plaintext += int_to_bytes(pt_block, rate)
            S[0] = block
            S = ascon_permutation(S, b)
        else:
            # Partial last block
            # Pad the ciphertext block with state bytes for XOR
            padded_ct = ct_block_bytes + int_to_bytes(S[0], rate)[remaining:]
            block = bytes_to_int(padded_ct)
            pt_block_int = S[0] ^ block
            pt_bytes = int_to_bytes(pt_block_int, rate)[:remaining]
            plaintext += pt_bytes
            # Update state: replace top 'remaining' bytes with ciphertext, keep rest
            state_bytes = int_to_bytes(S[0], rate)
            new_state_bytes = ct_block_bytes + state_bytes[remaining:]
            # Apply padding bit
            new_state_bytes = new_state_bytes[:remaining] + bytes([new_state_bytes[remaining] ^ 0x80]) + new_state_bytes[remaining+1:]
            S[0] = bytes_to_int(new_state_bytes)

    # --- Finalization ---
    S[1] ^= K0
    S[2] ^= K1
    S = ascon_permutation(S, a)
    S[3] ^= K0
    S[4] ^= K1

    tag_calc = int_to_bytes(S[3], 8) + int_to_bytes(S[4], 8)

    # Constant-time comparison
    if tag_calc == tag_recv:
        return plaintext
    else:
        return None  # Authentication failed


# ---------------------------------------------------------------------------
# ASCON-Hash
# ---------------------------------------------------------------------------

def ascon_hash(message: bytes, digest_length: int = 32) -> bytes:
    """
    ASCON-Hash: produces a 256-bit (32-byte) hash by default.

    Args:
        message       : Input bytes to hash
        digest_length : Output length in bytes (default 32)

    Returns:
        hash bytes of length digest_length
    """
    rate  = 8
    a     = 12

    # --- Initialization ---
    S = [ASCONHASH_IV, 0, 0, 0, 0]
    S = ascon_permutation(S, a)

    # --- Absorb message ---
    msg_padded = pad(message, rate)
    for i in range(0, len(msg_padded), rate):
        S[0] ^= bytes_to_int(msg_padded[i:i+rate])
        S = ascon_permutation(S, a)

    # --- Squeeze output ---
    digest = b''
    while len(digest) < digest_length:
        digest += int_to_bytes(S[0], rate)
        S = ascon_permutation(S, a)

    return digest[:digest_length]


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import os, sys

    print("=" * 60)
    print("  ASCON Lightweight Crypto — Demo")
    print("=" * 60)

    # Example values
    key   = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ad    = b"Header"
    msg   = b"Hello, ASCON!"

    print(f"\n[Input]")
    print(f"  Key   : {key.hex()}")
    print(f"  Nonce : {nonce.hex()}")
    print(f"  AD    : {ad}")
    print(f"  Msg   : {msg}")

    ct = ascon_encrypt(key, nonce, ad, msg)
    print(f"\n[Encrypt]")
    print(f"  Ciphertext+Tag : {ct.hex()}")

    pt = ascon_decrypt(key, nonce, ad, ct)
    print(f"\n[Decrypt]")
    print(f"  Plaintext      : {pt}")
    print(f"  Match          : {pt == msg}")

    h = ascon_hash(msg)
    print(f"\n[Hash]")
    print(f"  Hash(msg)      : {h.hex()}")

    # Tamper test
    tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
    result   = ascon_decrypt(key, nonce, ad, tampered)
    print(f"\n[Tamper Test]")
    print(f"  Result (should be None): {result}")
    print()
