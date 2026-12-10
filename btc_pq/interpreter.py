"""Offline reference Python consensus verifier for P2MR + ML-DSA-44 spends.

Matches the specification in docs/BIN-draft-p2mr-mldsa.md,
docs/size-limit-alternatives.md (Option B: OP_CHECKSIG_MLDSA_CHUNKED),
and docs/pq-csfs.md (OP_CHECKSIGFROMSTACK with ML-DSA-44 and ctx="bitcoin/csfs").

Returns "OK" or the Bitcoin Inquisition ScriptError name (without SCRIPT_ERR_).
"""

from __future__ import annotations

from collections.abc import Sequence

import oqs

from btc_pq import (
    CSFS_MLDSA_CONTEXT,
    KEY_VERSION_MLDSA,
    LEAF_PQ,
    LEAF_TAPSCRIPT,
    MAX_CHUNKS_MLDSA,
    MAX_ELEMENT_PQ,
    MAX_ELEMENT_TAPSCRIPT,
    MAX_MERKLE_DEPTH,
    MAX_STACK_SIZE,
    MLDSA44_ALG,
    MLDSA44_PK_SIZE,
    MLDSA44_SIG_SIZE,
    OP_1,
    OP_16,
    OP_1NEGATE,
    OP_2,
    OP_2DUP,
    OP_3DUP,
    OP_CHECKSIGFROMSTACK,
    OP_CHECKSIG_MLDSA,
    OP_CHECKSIG_MLDSA_CHUNKED,
    OP_DROP,
    OP_DUP,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FALSE,
    OP_INTERNALKEY,
    OP_PUSHDATA1,
    OP_PUSHDATA2,
    OP_PUSHDATA4,
    OP_RETURN,
    OP_VERIFY,
    VALIDATION_WEIGHT_MLDSA,
    VALIDATION_WEIGHT_OFFSET,
)
from btc_pq.p2mr import (
    compact_size,
    decode_script_num,
    leaf_hash,
    verify_merkle_proof,
)
from btc_pq.tx import (
    SIGHASH_DEFAULT,
    VALID_SIGHASH_TYPES,
    Tx,
    TxOut,
    bip341_script_sighash,
)


def _cast_to_bool(item: bytes) -> bool:
    for i, b in enumerate(item):
        if b != 0:
            if i == len(item) - 1 and b == 0x80:
                return False
            return True
    return False


def _witness_serialized_size(witness: Sequence[bytes]) -> int:
    """Serialized size of a witness stack (matching Bitcoin Core's GetSerializeSize)."""
    return len(compact_size(len(witness))) + sum(len(compact_size(len(w))) + len(w) for w in witness)


def _verify_mldsa44(msg: bytes, sig: bytes, pk: bytes, *, context: bytes | None = None) -> bool:
    with oqs.Signature(MLDSA44_ALG) as verifier:
        if context is None:
            return bool(verifier.verify(msg, sig, pk))
        return bool(verifier.verify_with_ctx_str(msg, sig, context, pk))


def _check_mldsa_sig(
    sig: bytes,
    pk: bytes,
    tx: Tx,
    index: int,
    prevouts: Sequence[TxOut],
    tapleaf: bytes,
    annex: bytes | None,
    budget: list[int],
) -> tuple[bool, str | None]:
    """Shared ML-DSA-44 check for OP_CHECKSIG_MLDSA and OP_CHECKSIG_MLDSA_CHUNKED.

    Returns `(push_true, error_or_none)`.
    """
    if sig:
        budget[0] -= VALIDATION_WEIGHT_MLDSA
        if budget[0] < 0:
            return False, "TAPSCRIPT_VALIDATION_WEIGHT"
    if len(pk) != MLDSA44_PK_SIZE:
        return False, "MLDSA_PUBKEY_SIZE"
    if not sig:
        return False, None

    if len(sig) == MLDSA44_SIG_SIZE:
        hash_type = SIGHASH_DEFAULT
        raw_sig = sig
    elif len(sig) == MLDSA44_SIG_SIZE + 1:
        hash_type = sig[-1]
        if hash_type == SIGHASH_DEFAULT or hash_type not in VALID_SIGHASH_TYPES:
            return False, "MLDSA_SIG_HASHTYPE"
        raw_sig = sig[:-1]
    else:
        return False, "MLDSA_SIG_SIZE"

    try:
        msg = bip341_script_sighash(
            tx,
            index,
            prevouts,
            tapleaf,
            key_version=KEY_VERSION_MLDSA,
            hash_type=hash_type,
            annex=annex,
        )
    except ValueError:
        return False, "MLDSA_SIG_HASHTYPE"

    if not _verify_mldsa44(msg, raw_sig, pk):
        return False, "MLDSA_SIG"
    return True, None


def _pop_chunks(stack: list[bytes], max_chunks: int, chunk_size: int) -> tuple[bytes | None, str | None]:
    """Pop `<c_1> .. <c_k> <k>` from `stack` and join canonical chunks."""
    if not stack:
        return None, "INVALID_STACK_OPERATION"
    count_bytes = stack.pop()
    try:
        k = decode_script_num(count_bytes)
    except ValueError:
        return None, "MINIMALDATA"
    if k < 0 or k > max_chunks:
        return None, "MLDSA_CHUNK_COUNT"
    if len(stack) < k:
        return None, "INVALID_STACK_OPERATION"
    if k == 0:
        return b"", None
    chunks = [stack.pop() for _ in range(k)]
    chunks.reverse()
    for idx, chunk in enumerate(chunks):
        is_last = idx == k - 1
        if is_last:
            if not (1 <= len(chunk) <= chunk_size):
                return None, "MLDSA_CHUNK_SIZE"
        else:
            if len(chunk) != chunk_size:
                return None, "MLDSA_CHUNK_SIZE"
    return b"".join(chunks), None


def verify_p2mr_spend(
    tx: Tx,
    index: int,
    prevouts: Sequence[TxOut],
    *,
    bip360_version: str = "0.13",
) -> str:
    """Verify input `index` of `tx` against `prevouts` under P2MR + ML-DSA consensus rules.

    Args:
        tx: Parsed or constructed transaction.
        index: Input index to verify.
        prevouts: All spent outputs matching `tx.vin`.
        bip360_version: `"0.13"` (default, depth-zero executes script) or
            `"0.12"` (depth-zero succeeds without executing).

    Returns:
        `"OK"` if valid, or the Bitcoin Inquisition `ScriptError` name.
    """
    if bip360_version not in ("0.12", "0.13"):
        raise ValueError(f"unsupported bip360_version: {bip360_version!r}")

    spk = prevouts[index].script_pubkey
    if len(spk) != 34 or spk[0] != OP_2 or spk[1] != 32:
        return "WITNESS_PROGRAM_WRONG_LENGTH"
    root = spk[2:]

    witness = list(tx.vin[index].witness)
    if not witness:
        return "WITNESS_PROGRAM_WITNESS_EMPTY"

    # BIP-341 / BIP-360 annex handling (last witness item starting with 0x50 when >= 2 items)
    annex: bytes | None = None
    if len(witness) >= 2 and witness[-1] and witness[-1][0] == 0x50:
        annex = witness.pop()

    # P2MR is script-path only: at least [script, control] must remain
    if len(witness) < 2:
        return "WITNESS_PROGRAM_MISMATCH"

    control = witness.pop()
    script = witness.pop()

    if len(control) < 1 or (len(control) - 1) % 32 != 0:
        return "TAPROOT_WRONG_CONTROL_SIZE"
    depth = (len(control) - 1) // 32
    if depth > MAX_MERKLE_DEPTH:
        return "TAPROOT_WRONG_CONTROL_SIZE"

    ok, err, leaf_version = verify_merkle_proof(root, script, control)
    if not ok:
        return err

    # BIP-360 0.12.0 auto-succeeded depth-zero leaves; 0.13.0 restores script execution.
    if depth == 0 and bip360_version == "0.12":
        return "OK"

    if leaf_version not in (LEAF_TAPSCRIPT, LEAF_PQ):
        # Unknown leaf versions succeed by consensus (soft-fork upgrade hook)
        return "OK"

    max_elem = MAX_ELEMENT_PQ if leaf_version == LEAF_PQ else MAX_ELEMENT_TAPSCRIPT

    # Initial witness stack size & element size limits
    if len(witness) > MAX_STACK_SIZE:
        return "STACK_SIZE"
    for item in witness:
        if len(item) > max_elem:
            return "PUSH_SIZE"

    stack = list(witness)
    tapleaf = leaf_hash(leaf_version, script)
    # BIP-342 validation weight budget uses the full witness serialized size + 50
    budget = [_witness_serialized_size(tx.vin[index].witness) + VALIDATION_WEIGHT_OFFSET]

    pc = 0
    n = len(script)
    while pc < n:
        op = script[pc]
        pc += 1

        # Data pushes
        if op == OP_FALSE:
            stack.append(b"")
        elif 1 <= op <= 0x4B:
            if pc + op > n:
                return "BAD_OPCODE"
            if op > max_elem:
                return "PUSH_SIZE"
            stack.append(script[pc:pc + op])
            pc += op
        elif op == OP_PUSHDATA1:
            if pc + 1 > n:
                return "BAD_OPCODE"
            length = script[pc]
            pc += 1
            if pc + length > n:
                return "BAD_OPCODE"
            if length > max_elem:
                return "PUSH_SIZE"
            stack.append(script[pc:pc + length])
            pc += length
        elif op == OP_PUSHDATA2:
            if pc + 2 > n:
                return "BAD_OPCODE"
            length = int.from_bytes(script[pc:pc + 2], "little")
            pc += 2
            if pc + length > n:
                return "BAD_OPCODE"
            if length > max_elem:
                return "PUSH_SIZE"
            stack.append(script[pc:pc + length])
            pc += length
        elif op == OP_PUSHDATA4:
            if pc + 4 > n:
                return "BAD_OPCODE"
            length = int.from_bytes(script[pc:pc + 4], "little")
            pc += 4
            if pc + length > n:
                return "BAD_OPCODE"
            if length > max_elem:
                return "PUSH_SIZE"
            stack.append(script[pc:pc + length])
            pc += length
        elif op == OP_1NEGATE:
            stack.append(b"\x81")
        elif OP_1 <= op <= OP_16:
            stack.append(bytes([op - OP_1 + 1]))

        # Control / basic stack ops
        elif op == OP_RETURN:
            return "OP_RETURN"
        elif op == OP_VERIFY:
            if not stack:
                return "INVALID_STACK_OPERATION"
            if not _cast_to_bool(stack.pop()):
                return "VERIFY"
        elif op == OP_DUP:
            if not stack:
                return "INVALID_STACK_OPERATION"
            stack.append(stack[-1])
        elif op == OP_2DUP:
            if len(stack) < 2:
                return "INVALID_STACK_OPERATION"
            stack.extend(stack[-2:])
        elif op == OP_3DUP:
            if len(stack) < 3:
                return "INVALID_STACK_OPERATION"
            stack.extend(stack[-3:])
        elif op == OP_DROP:
            if not stack:
                return "INVALID_STACK_OPERATION"
            stack.pop()
        elif op == OP_EQUAL:
            if len(stack) < 2:
                return "INVALID_STACK_OPERATION"
            b = stack.pop()
            a = stack.pop()
            stack.append(b"\x01" if a == b else b"")
        elif op == OP_EQUALVERIFY:
            if len(stack) < 2:
                return "INVALID_STACK_OPERATION"
            b = stack.pop()
            a = stack.pop()
            if a != b:
                return "EQUALVERIFY"
        elif op == OP_INTERNALKEY:
            # P2MR has no internal key: fail script execution cleanly
            return "INVALID_STACK_OPERATION"

        # Option A: OP_CHECKSIG_MLDSA (0xc4)
        elif op == OP_CHECKSIG_MLDSA:
            if len(stack) < 2:
                return "INVALID_STACK_OPERATION"
            pk = stack.pop()
            sig = stack.pop()
            ok_sig, err = _check_mldsa_sig(sig, pk, tx, index, prevouts, tapleaf, annex, budget)
            if err is not None:
                return err
            stack.append(b"\x01" if ok_sig else b"")

        # Option B: OP_CHECKSIG_MLDSA_CHUNKED (0xc5)
        elif op == OP_CHECKSIG_MLDSA_CHUNKED:
            pk, err = _pop_chunks(stack, MAX_CHUNKS_MLDSA, MAX_ELEMENT_TAPSCRIPT)
            if err is not None or pk is None:
                return err or "INVALID_STACK_OPERATION"
            sig, err = _pop_chunks(stack, MAX_CHUNKS_MLDSA, MAX_ELEMENT_TAPSCRIPT)
            if err is not None or sig is None:
                return err or "INVALID_STACK_OPERATION"
            ok_sig, err = _check_mldsa_sig(sig, pk, tx, index, prevouts, tapleaf, annex, budget)
            if err is not None:
                return err
            stack.append(b"\x01" if ok_sig else b"")

        # PQ_CSFS: BIP-348 OP_CHECKSIGFROMSTACK (0xcc) extended with 1,312-byte ML-DSA-44 key
        elif op == OP_CHECKSIGFROMSTACK:
            if len(stack) < 3:
                return "INVALID_STACK_OPERATION"
            pk = stack.pop()
            msg = stack.pop()
            sig = stack.pop()
            if not pk:
                return "TAPSCRIPT_EMPTY_PUBKEY"
            if len(pk) == MLDSA44_PK_SIZE:
                if not sig:
                    stack.append(b"")
                else:
                    budget[0] -= VALIDATION_WEIGHT_MLDSA
                    if budget[0] < 0:
                        return "TAPSCRIPT_VALIDATION_WEIGHT"
                    if len(sig) != MLDSA44_SIG_SIZE:
                        return "MLDSA_SIG_SIZE"
                    if not _verify_mldsa44(msg, sig, pk, context=CSFS_MLDSA_CONTEXT):
                        return "MLDSA_SIG"
                    stack.append(b"\x01")
            else:
                # Unknown public key type succeeds for non-empty sig per BIP-348
                if sig:
                    budget[0] -= 50
                    if budget[0] < 0:
                        return "TAPSCRIPT_VALIDATION_WEIGHT"
                    stack.append(b"\x01")
                else:
                    stack.append(b"")
        else:
            return "BAD_OPCODE"

        if len(stack) > MAX_STACK_SIZE:
            return "STACK_SIZE"

    if len(stack) != 1:
        return "CLEANSTACK"
    if not _cast_to_bool(stack[0]):
        return "EVAL_FALSE"
    return "OK"
