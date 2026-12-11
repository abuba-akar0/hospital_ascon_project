"""
ascon128.py - Ascon-128 authenticated encryption, written from scratch.

Ascon-128 (version 1.2) is the lightweight cipher that won the NIST
Lightweight Cryptography competition. It gives:
  * confidentiality  - the heart-rate reading cannot be read
  * integrity        - any change to the ciphertext is detected (tag check)

Parameters of Ascon-128:
  key   = 128 bits (16 bytes)
  nonce = 128 bits (16 bytes)  - must be different for every message
  tag   = 128 bits (16 bytes)
  rate  = 64 bits  (8 bytes)   - data is processed 8 bytes at a time
  rounds: a = 12 (initialisation / finalisation), b = 6 (data blocks)

The internal state is 320 bits = five 64-bit words x0..x4.
Only Python built-ins are used. No crypto library is used for Ascon itself.
"""

MASK64 = 0xFFFFFFFFFFFFFFFF          # keeps numbers inside 64 bits

# Ascon-128 settings
KEY_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 16
RATE = 8                              # bytes absorbed per block
ROUNDS_A = 12
ROUNDS_B = 6
# IV = key bits (128) | rate bits (64) | a (12) | b (6) | zeros
IV = 0x80400C0600000000

# Round constants for the 12 rounds (p^6 uses the last 6 of these)
ROUND_CONSTANTS = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5,
                   0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]


class AuthenticationError(Exception):
    """Raised when the tag does not match (data was changed or wrong key)."""


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
def rotr(x, n):
    """Rotate a 64-bit word x to the right by n bits."""
    return ((x >> n) | (x << (64 - n))) & MASK64


def bytes_to_int(b):
    """Big-endian bytes -> integer."""
    return int.from_bytes(b, "big")


def int_to_bytes(x, n):
    """Integer -> n big-endian bytes."""
    return x.to_bytes(n, "big")


def pad(data):
    """Ascon padding: add byte 0x80, then zeros, up to a multiple of 8 bytes."""
    padding_len = RATE - (len(data) % RATE)
    return data + b"\x80" + b"\x00" * (padding_len - 1)


def state_hex(S):
    """Readable form of the 5-word state, used for the step-by-step trace."""
    return " ".join(f"{w:016x}" for w in S)


# ---------------------------------------------------------------------------
# The Ascon permutation p^r
# Each round = (1) add round constant, (2) 5-bit S-box layer, (3) linear layer
# ---------------------------------------------------------------------------
def permutation(S, rounds):
    """Apply `rounds` rounds of the Ascon permutation to state S (list of 5 ints)."""
    x0, x1, x2, x3, x4 = S
    for r in range(12 - rounds, 12):
        # (1) Round constant addition
        x2 ^= ROUND_CONSTANTS[r]

        # (2) Substitution layer: the 5-bit S-box applied to all 64 columns
        #     in parallel (bitsliced form from the Ascon specification)
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        t0 = (~x0 & MASK64) & x1
        t1 = (~x1 & MASK64) & x2
        t2 = (~x2 & MASK64) & x3
        t3 = (~x3 & MASK64) & x4
        t4 = (~x4 & MASK64) & x0
        x0 ^= t1
        x1 ^= t2
        x2 ^= t3
        x3 ^= t4
        x4 ^= t0
        x1 ^= x0
        x0 ^= x4
        x3 ^= x2
        x2 = ~x2 & MASK64

        # (3) Linear diffusion layer: each word mixed with two rotations of itself
        x0 ^= rotr(x0, 19) ^ rotr(x0, 28)
        x1 ^= rotr(x1, 61) ^ rotr(x1, 39)
        x2 ^= rotr(x2, 1) ^ rotr(x2, 6)
        x3 ^= rotr(x3, 10) ^ rotr(x3, 17)
        x4 ^= rotr(x4, 7) ^ rotr(x4, 41)
    S[0], S[1], S[2], S[3], S[4] = x0, x1, x2, x3, x4


# ---------------------------------------------------------------------------
# The four phases of Ascon-128
# ---------------------------------------------------------------------------
def _initialise(key, nonce, trace):
    K0, K1 = bytes_to_int(key[:8]), bytes_to_int(key[8:])
    N0, N1 = bytes_to_int(nonce[:8]), bytes_to_int(nonce[8:])
    S = [IV, K0, K1, N0, N1]
    if trace:
        print("  [Init]  state = IV || K || N :", state_hex(S))
    permutation(S, ROUNDS_A)
    S[3] ^= K0
    S[4] ^= K1
    if trace:
        print("  [Init]  after p^12 and XOR key:", state_hex(S))
    return S, K0, K1


def _process_ad(S, ad, trace):
    if len(ad) > 0:
        padded = pad(ad)
        for i in range(0, len(padded), RATE):
            S[0] ^= bytes_to_int(padded[i:i + RATE])
            permutation(S, ROUNDS_B)
        if trace:
            print(f"  [AD]    absorbed {len(padded) // RATE} block(s) of associated data")
    # Domain separation: marks the end of associated data
    S[4] ^= 1
    if trace:
        print("  [AD]    after domain separation  :", state_hex(S))


def _finalise(S, K0, K1, trace):
    S[1] ^= K0
    S[2] ^= K1
    permutation(S, ROUNDS_A)
    tag = int_to_bytes(S[3] ^ K0, 8) + int_to_bytes(S[4] ^ K1, 8)
    if trace:
        print("  [Final] tag =", tag.hex())
    return tag


def _check_inputs(key, nonce):
    if len(key) != KEY_SIZE:
        raise ValueError("Ascon-128 key must be 16 bytes")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Ascon-128 nonce must be 16 bytes")


# ---------------------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------------------
def encrypt(key, nonce, associated_data, plaintext, trace=False):
    """
    Encrypt and authenticate.
    Returns ciphertext || tag  (len(plaintext) + 16 bytes).
    associated_data is authenticated but NOT encrypted (e.g. the sensor ID).
    """
    _check_inputs(key, nonce)
    S, K0, K1 = _initialise(key, nonce, trace)
    _process_ad(S, associated_data, trace)

    # Plaintext: XOR each 8-byte block into x0; x0 becomes the ciphertext block
    padded = pad(plaintext)
    ciphertext = b""
    blocks = len(padded) // RATE
    for i in range(blocks):
        S[0] ^= bytes_to_int(padded[i * RATE:(i + 1) * RATE])
        ciphertext += int_to_bytes(S[0], RATE)
        if i < blocks - 1:                     # no permutation after last block
            permutation(S, ROUNDS_B)
    ciphertext = ciphertext[:len(plaintext)]   # drop the padding bytes
    if trace:
        print(f"  [PT]    encrypted {len(plaintext)} byte(s) ->", ciphertext.hex() or "(empty)")

    tag = _finalise(S, K0, K1, trace)
    return ciphertext + tag


def decrypt(key, nonce, associated_data, ciphertext_and_tag, trace=False):
    """
    Verify and decrypt.
    Returns the plaintext, or raises AuthenticationError if the tag is wrong.
    """
    _check_inputs(key, nonce)
    if len(ciphertext_and_tag) < TAG_SIZE:
        raise AuthenticationError("message too short to contain a tag")
    ciphertext = ciphertext_and_tag[:-TAG_SIZE]
    received_tag = ciphertext_and_tag[-TAG_SIZE:]

    S, K0, K1 = _initialise(key, nonce, trace)
    _process_ad(S, associated_data, trace)

    # Ciphertext: full blocks
    plaintext = b""
    full = len(ciphertext) // RATE
    for i in range(full):
        c = bytes_to_int(ciphertext[i * RATE:(i + 1) * RATE])
        plaintext += int_to_bytes(S[0] ^ c, RATE)
        S[0] = c
        permutation(S, ROUNDS_B)

    # Last (partial or empty) block
    last = ciphertext[full * RATE:]
    n = len(last)
    keystream = int_to_bytes(S[0], RATE)
    plaintext += bytes(a ^ b for a, b in zip(last, keystream[:n]))
    # Replace the first n bytes of x0 with the ciphertext, then add padding bit
    x0_bytes = bytearray(keystream)
    x0_bytes[:n] = last
    x0_bytes[n] ^= 0x80
    S[0] = bytes_to_int(bytes(x0_bytes))
    if trace:
        print(f"  [CT]    decrypted {len(ciphertext)} byte(s)")

    expected_tag = _finalise(S, K0, K1, trace)

    # Compare tags without stopping early (avoids leaking timing information)
    diff = 0
    for a, b in zip(expected_tag, received_tag):
        diff |= a ^ b
    if diff != 0:
        if trace:
            print("  [Check] received tag =", received_tag.hex(), "-> MISMATCH")
        raise AuthenticationError("tag mismatch: message was changed or key is wrong")
    if trace:
        print("  [Check] received tag matches -> message accepted")
    return plaintext


if __name__ == "__main__":
    # Small step-by-step example (official test vector Count = 1 of the KAT file)
    key = bytes(range(16))
    nonce = bytes(range(16))
    print("Ascon-128 step-by-step trace (KAT Count = 1: empty PT and AD)")
    out = encrypt(key, nonce, b"", b"", trace=True)
    print("Output CT =", out.hex().upper())
    print("Expected  = E355159F292911F794CB1432A0103A8A")
