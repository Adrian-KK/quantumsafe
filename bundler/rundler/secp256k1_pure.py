"""Pure-Python stdlib Keccak-256 and secp256k1 helpers (no third-party packages).

Provides in-process Ethereum address derivation, key-to-address pairing checks
(Phase 7 T1 L1 N-3), EIP-2 low-s RFC 6979 ECDSA signing, and ecrecover without
ever placing private keys on command lines, in files, or in logs.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets


# Ethereum Keccak-256 round constants and rotation offsets (original Keccak padding 0x01).
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_RHO = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1

# secp256k1 domain parameters.
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

_PRIVKEY_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x][y] ^= dx
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(state[x][y], _KECCAK_RHO[x][y])
        for x in range(5):
            x1 = (x + 1) % 5
            x2 = (x + 2) % 5
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[x1][y] & _MASK64) & b[x2][y])
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (pre-NIST 0x01 padding)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)


def to_checksum_address(address: str) -> str:
    """Return the EIP-55 checksummed address for a 20-byte 0x-prefixed hex address."""
    if not _ADDR_RE.fullmatch(address):
        raise ValueError("Invalid Ethereum address format")
    raw = address[2:].lower()
    digest = keccak256(raw.encode("ascii")).hex()
    chars = [
        ch.upper() if ch in "abcdef" and int(digest[idx], 16) >= 8 else ch
        for idx, ch in enumerate(raw)
    ]
    return "0x" + "".join(chars)


def _point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        slope = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
    else:
        slope = ((y2 - y1) * pow(x2 - x1, -1, SECP256K1_P)) % SECP256K1_P
    x3 = (slope * slope - x1 - x2) % SECP256K1_P
    y3 = (slope * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _scalar_mul(scalar: int, point: tuple[int, int] = SECP256K1_G) -> tuple[int, int]:
    k = scalar % SECP256K1_N
    if k == 0:
        raise ValueError("Scalar must be in [1, SECP256K1_N - 1]")
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    if result is None:
        raise ValueError("Point at infinity")
    return result


def _parse_private_key_int(private_key_hex: str) -> int:
    if not _PRIVKEY_RE.fullmatch(private_key_hex):
        raise ValueError("Private key must be a 32-byte 0x-prefixed hex string")
    scalar = int(private_key_hex, 16)
    if not (1 <= scalar < SECP256K1_N):
        raise ValueError("Private key scalar out of secp256k1 range")
    return scalar


def private_key_to_address(private_key_hex: str) -> str:
    """Derive the EIP-55 Ethereum address from a 32-byte hex private key in memory."""
    scalar = _parse_private_key_int(private_key_hex)
    x, y = _scalar_mul(scalar)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return to_checksum_address("0x" + keccak256(pub)[-20:].hex())


def verify_key_address_pair(private_key_hex: str, expected_address: str) -> str:
    """Verify private_key_hex derives expected_address; never includes the key in errors."""
    if not _ADDR_RE.fullmatch(expected_address):
        raise ValueError("Expected address must be a 20-byte 0x-prefixed hex string")
    derived = private_key_to_address(private_key_hex)
    if derived.lower() != expected_address.lower():
        raise ValueError(
            "SIGNER_PRIVATE_KEYS does not match DEV_SIGNER_ADDRESS "
            f"(derived {derived}, expected {to_checksum_address(expected_address)})"
        )
    return derived


def _rfc6979_k(priv_int: int, digest32: bytes) -> int:
    """Generate deterministic nonce k per RFC 6979 (HMAC-SHA256)."""
    x = priv_int.to_bytes(32, "big")
    h1_int = int.from_bytes(digest32, "big") % SECP256K1_N
    h1 = h1_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < SECP256K1_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest_low_s(private_key_hex: str, digest32: bytes) -> bytes:
    """Sign a 32-byte digest with RFC 6979 + EIP-2 low-s; returns 65-byte r||s||v."""
    if len(digest32) != 32:
        raise ValueError("Digest must be exactly 32 bytes")
    d = _parse_private_key_int(private_key_hex)
    z = int.from_bytes(digest32, "big")
    k = _rfc6979_k(d, digest32)
    rx, ry = _scalar_mul(k)
    r = rx % SECP256K1_N
    if r == 0:
        raise ValueError("Degenerate ECDSA r == 0")
    s = (pow(k, -1, SECP256K1_N) * (z + r * d)) % SECP256K1_N
    if s == 0:
        raise ValueError("Degenerate ECDSA s == 0")
    recid = (ry & 1) | (2 if rx >= SECP256K1_N else 0)
    if s > SECP256K1_HALF_N:
        s = SECP256K1_N - s
        recid ^= 1
    v = 27 + recid
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def ecrecover(digest32: bytes, sig65: bytes) -> str:
    """Recover EIP-55 checksummed signer address from 32-byte digest and 65-byte sig."""
    if len(digest32) != 32 or len(sig65) != 65:
        raise ValueError("Expected 32-byte digest and 65-byte signature")
    r = int.from_bytes(sig65[0:32], "big")
    s = int.from_bytes(sig65[32:64], "big")
    v = sig65[64]
    if not (1 <= r < SECP256K1_N and 1 <= s < SECP256K1_N):
        raise ValueError("Signature scalar out of range")
    recid = v - 27 if v >= 27 else v
    if recid not in (0, 1, 2, 3):
        raise ValueError("Invalid recovery ID")
    x = r + (recid >> 1) * SECP256K1_N
    if x >= SECP256K1_P:
        raise ValueError("Recovered x >= field prime")
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if pow(y, 2, SECP256K1_P) != y_sq:
        raise ValueError("Point not on secp256k1 curve")
    if (y & 1) != (recid & 1):
        y = SECP256K1_P - y
    z = int.from_bytes(digest32, "big")
    r_inv = pow(r, -1, SECP256K1_N)
    u1 = (-z * r_inv) % SECP256K1_N
    u2 = (s * r_inv) % SECP256K1_N
    q = _point_add(_scalar_mul(u2, (x, y)), _scalar_mul(u1, SECP256K1_G))
    if q is None:
        raise ValueError("Recovered point at infinity")
    pub = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return to_checksum_address("0x" + keccak256(pub)[-20:].hex())


def generate_ephemeral_keypair() -> tuple[str, str]:
    """Generate a disposable in-memory secp256k1 keypair for local testnet use only."""
    scalar = secrets.randbelow(SECP256K1_N - 1) + 1
    priv_hex = f"0x{scalar:064x}"
    return priv_hex, private_key_to_address(priv_hex)


def self_test() -> dict[str, object]:
    """Run deterministic KATs + ephemeral sign/ecrecover round-trip (no key literals)."""
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert keccak256(b"transfer(address,uint256)").hex()[:8] == "a9059cbb"
    addr_1 = private_key_to_address(f"0x{1:064x}")
    assert addr_1 == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf", addr_1
    addr_2 = private_key_to_address(f"0x{2:064x}")
    assert addr_2 == "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF", addr_2

    assert verify_key_address_pair(f"0x{1:064x}", addr_1.lower()) == addr_1
    mismatch_caught = False
    try:
        verify_key_address_pair(f"0x{1:064x}", addr_2)
    except ValueError as err:
        mismatch_caught = "does not match" in str(err) and f"{1:064x}" not in str(err)
    assert mismatch_caught, "Expected mismatch error without leaking private key"

    eph_key, eph_addr = generate_ephemeral_keypair()
    digest = keccak256(b"QuantumSafe.Phase7.SelfTest")
    sig = sign_digest_low_s(eph_key, digest)
    assert len(sig) == 65
    s_val = int.from_bytes(sig[32:64], "big")
    assert 1 <= s_val <= SECP256K1_HALF_N
    assert sig[64] in (27, 28)
    assert ecrecover(digest, sig) == eph_addr
    return {
        "keccak256EmptyOk": True,
        "scalar1Address": addr_1,
        "scalar2Address": addr_2,
        "mismatchRejectedWithoutKeyLeak": mismatch_caught,
        "ephemeralLowSRoundTripOk": True,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(self_test(), indent=2))
