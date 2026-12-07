from typing import Dict, List, Optional, Tuple

from .tx import Tx

DISABLE = 1 << 31
TYPE = 1 << 22
LOCKTIME_THRESHOLD = 500000000
FINAL = 0xFFFFFFFF


def decode_sequence(sequence: int, version: int) -> Tuple[str, int]:
    """BIP-68 meaning of nSequence: ('disabled' | 'ignored' | 'blocks' | 'seconds', amount)."""
    if sequence & DISABLE:
        return "disabled", 0
    if version < 2:
        return "ignored", 0
    value = sequence & 0xFFFF
    if sequence & TYPE:
        return "seconds", value * 512
    return "blocks", value


def locktime_kind(locktime: int) -> str:
    return "height" if locktime < LOCKTIME_THRESHOLD else "time"


def is_final(tx: Tx, chain: Optional[Dict[str, int]]) -> Optional[bool]:
    """IsFinalTx; None when the answer needs a chain position that was not given."""
    if tx.locktime == 0 or all(tin.sequence == FINAL for tin in tx.inputs):
        return True
    if chain is None:
        return None
    limit = chain["height"] if locktime_kind(tx.locktime) == "height" else chain["mtp"]
    return tx.locktime < limit


def sequence_locks_ok(tx: Tx, chain: Optional[Dict[str, int]],
                      prevouts: Optional[List[Dict[str, int]]]) -> Optional[bool]:
    """Last-invalid semantics: the lock holds while min_height >= block height or min_time >= previous block MTP."""
    min_height = -1
    min_time = -1
    active = False
    for i, tin in enumerate(tx.inputs):
        kind, amount = decode_sequence(tin.sequence, tx.version)
        if kind not in ("blocks", "seconds"):
            continue
        active = True
        if prevouts is None:
            continue
        if kind == "blocks":
            min_height = max(min_height, prevouts[i]["height"] + amount - 1)
        else:
            min_time = max(min_time, prevouts[i]["mtp_before"] + amount - 1)
    if not active:
        return True
    if chain is None or prevouts is None:
        return None
    return min_height < chain["height"] and min_time < chain["mtp"]


def describe(sequence: int, version: int) -> str:
    kind, amount = decode_sequence(sequence, version)
    if kind == "disabled":
        return "relative lock disabled (bit 31 set)"
    if kind == "ignored":
        return "relative lock ignored (version below 2)"
    if kind == "blocks":
        return "relative lock of %d blocks" % amount
    return "relative lock of %d seconds" % amount


def signals_replacement(tx: Tx) -> bool:
    return any(tin.sequence < 0xFFFFFFFE for tin in tx.inputs)
