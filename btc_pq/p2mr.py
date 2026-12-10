"""BIP-360 (Pay to Merkle Root) hashing, script tree, bech32m, and chunking helpers."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from btc_pq import (
    LEAF_TAPSCRIPT,
    MAX_ELEMENT_TAPSCRIPT,
    OP_1,
    OP_2,
    OP_CHECKSIG_MLDSA_CHUNKED,
    OP_FALSE,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    OP_PUSHDATA4,
)

BECH32M_CONST = 0x2BC830A3
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CHARSET_INV = {c: i for i, c in enumerate(CHARSET)}


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def dsha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = sha256(tag.encode("ascii"))
    return sha256(tag_hash + tag_hash + data)


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("compact_size requires a non-negative integer")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_compact_size(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    """Decode a Bitcoin CompactSize integer from `buf[pos:]`, returning `(val, next_pos)`."""
    if pos >= len(buf):
        raise ValueError("unexpected EOF reading CompactSize")
    first = buf[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    if pos + width > len(buf):
        raise ValueError("unexpected EOF reading CompactSize payload")
    val = int.from_bytes(buf[pos:pos + width], "little")
    return val, pos + width


def push_data(data: bytes) -> bytes:
    """Minimal-push script encoding for arbitrary byte strings."""
    n = len(data)
    if n == 0:
        return bytes([OP_FALSE])
    if n == 1 and 1 <= data[0] <= 16:
        return bytes([OP_1 + data[0] - 1])
    if n == 1 and data[0] == 0x81:
        return b"\x4f"  # OP_1NEGATE
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data
    return bytes([OP_PUSHDATA4]) + n.to_bytes(4, "little") + data


def encode_script_num(n: int) -> bytes:
    """Minimal CScriptNum byte encoding."""
    if n == 0:
        return b""
    neg = n < 0
    abs_n = -n if neg else n
    out = bytearray()
    while abs_n:
        out.append(abs_n & 0xFF)
        abs_n >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def decode_script_num(data: bytes, max_len: int = 4) -> int:
    """Decode a minimal CScriptNum byte vector, raising ValueError if non-minimal."""
    if len(data) > max_len:
        raise ValueError("script number overflow")
    if not data:
        return 0
    # Minimal encoding checks (BIP-62 / CScriptNum)
    if (data[-1] & 0x7F) == 0 and (len(data) == 1 or (data[-2] & 0x80) == 0):
        raise ValueError("non-minimal script number")
    neg = bool(data[-1] & 0x80)
    val = data[-1] & 0x7F
    for b in reversed(data[:-1]):
        val = (val << 8) | b
    return -val if neg else val


def push_int(n: int) -> bytes:
    """Minimal script push for a small integer."""
    if n == 0:
        return bytes([OP_FALSE])
    if n == -1:
        return b"\x4f"
    if 1 <= n <= 16:
        return bytes([OP_1 + n - 1])
    return push_data(encode_script_num(n))


def leaf_hash(version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def p2mr_script_pubkey(root: bytes) -> bytes:
    if len(root) != 32:
        raise ValueError(f"P2MR Merkle root must be 32 bytes, got {len(root)}")
    return bytes([OP_2, 32]) + root


def control_block(leaf_version: int, merkle_path: Sequence[bytes] = ()) -> bytes:
    """Build a BIP-360 control block: `bytes([leaf_version | 1]) + merkle_path`."""
    if leaf_version & 1:
        raise ValueError(f"leaf_version must be even, got 0x{leaf_version:02x}")
    for h in merkle_path:
        if len(h) != 32:
            raise ValueError(f"merkle path node must be 32 bytes, got {len(h)}")
    return bytes([leaf_version | 1]) + b"".join(merkle_path)


def build_tree(node) -> tuple[bytes, list[tuple[object, int, list[bytes]]]]:
    """Return `(merkle_root, [(leaf_id, leaf_version, merkle_path)])` for a nested-list tree.

    Each leaf is a dict with keys `id`, `leafVersion`, and `script` (hex str or bytes).
    """
    if isinstance(node, dict):
        raw_script = node["script"]
        script = bytes.fromhex(raw_script) if isinstance(raw_script, str) else raw_script
        ver = node["leafVersion"]
        return leaf_hash(ver, script), [(node["id"], ver, [])]
    left, right = node
    lh, lleaves = build_tree(left)
    rh, rleaves = build_tree(right)
    leaves = (
        [(i, v, p + [rh]) for i, v, p in lleaves]
        + [(i, v, p + [lh]) for i, v, p in rleaves]
    )
    return branch_hash(lh, rh), leaves


def verify_merkle_proof(root: bytes, script: bytes, control: bytes) -> tuple[bool, str, int]:
    """Validate a BIP-360 control block and Merkle inclusion proof.

    Returns `(ok, error_name, leaf_version)`.
    """
    if len(control) < 1 or (len(control) - 1) % 32 != 0:
        return False, "TAPROOT_WRONG_CONTROL_SIZE", 0
    if (control[0] & 1) != 1:
        return False, "P2MR_CONTROL_PARITY", 0
    leaf_version = control[0] & 0xFE
    h = leaf_hash(leaf_version, script)
    for i in range(1, len(control), 32):
        h = branch_hash(h, control[i:i + 32])
    if h != root:
        return False, "WITNESS_PROGRAM_MISMATCH", leaf_version
    return True, "OK", leaf_version


# --- Option B (OP_CHECKSIG_MLDSA_CHUNKED, 0xc5) helpers -----------------------

def chunk_bytes(data: bytes, chunk_size: int = MAX_ELEMENT_TAPSCRIPT) -> list[bytes]:
    """Split `data` into canonical chunks (every chunk except the last is `chunk_size`)."""
    if not data:
        return []
    return [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]


def mldsa_chunked_script(pubkey: bytes, chunk_size: int = MAX_ELEMENT_TAPSCRIPT) -> bytes:
    """Build `<pk_1> .. <pk_k> <k> OP_CHECKSIG_MLDSA_CHUNKED` for tapscript leaf 0xc0."""
    chunks = chunk_bytes(pubkey, chunk_size)
    return b"".join(push_data(c) for c in chunks) + push_int(len(chunks)) + bytes([OP_CHECKSIG_MLDSA_CHUNKED])


def mldsa_chunked_witness(sig: bytes, chunk_size: int = MAX_ELEMENT_TAPSCRIPT) -> list[bytes]:
    """Build witness items `[sig_1, ..., sig_n, encode_script_num(n)]` (or `[b'']` for empty sig)."""
    chunks = chunk_bytes(sig, chunk_size)
    return [*chunks, encode_script_num(len(chunks))]


# --- bech32m (BIP-350 reference algorithm) ------------------------------------

def _polymod(values: Sequence[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: Sequence[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        if v < 0 or (v >> frombits):
            raise ValueError("invalid value in convertbits")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("non-zero padding in convertbits")
    return ret


def segwit_address(hrp: str, version: int, program: bytes) -> str:
    """Encode a segwit v1+ address using bech32m (BIP-350)."""
    if not (1 <= version <= 16):
        raise ValueError("bech32m is for witness versions 1..16")
    data = [version] + _convertbits(program, 8, 5, pad=True)
    pm = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ BECH32M_CONST
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def decode_segwit_address(hrp: str, addr: str) -> tuple[int, bytes]:
    """Decode and validate a bech32m segwit v1+ address, returning `(version, program)`."""
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError("mixed case bech32m address")
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        raise ValueError("invalid bech32m separator position")
    got_hrp = addr[:pos]
    if got_hrp != hrp:
        raise ValueError(f"HRP mismatch: expected {hrp!r}, got {got_hrp!r}")
    try:
        data = [CHARSET_INV[c] for c in addr[pos + 1:]]
    except KeyError as exc:
        raise ValueError(f"invalid bech32m character: {exc}") from exc
    if _polymod(_hrp_expand(got_hrp) + data) != BECH32M_CONST:
        raise ValueError("invalid bech32m checksum")
    version = data[0]
    if not (1 <= version <= 16):
        raise ValueError(f"invalid witness version for bech32m: {version}")
    program = bytes(_convertbits(data[1:-6], 5, 8, pad=False))
    if not (2 <= len(program) <= 40):
        raise ValueError(f"invalid witness program length: {len(program)}")
    return version, program


# Keep backward-compatible default tapscript constant re-exported
DEFAULT_LEAF_VERSION = LEAF_TAPSCRIPT
