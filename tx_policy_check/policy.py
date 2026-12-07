from typing import Any, Dict, List, Optional, Tuple

from .tx import Tx, TxOut

OP_RETURN = 0x6A
OP_CHECKMULTISIG = 0xAE
OP_16 = 0x60


def parse_ops(script: bytes) -> Optional[List[Tuple[int, bytes]]]:
    """Split a script into (opcode, pushed data); None when a push runs past the end."""
    ops: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(script):
        op = script[pos]
        pos += 1
        size = 0
        if 1 <= op <= 75:
            size = op
        elif 76 <= op <= 78:
            width = {76: 1, 77: 2, 78: 4}[op]
            if pos + width > len(script):
                return None
            size = int.from_bytes(script[pos:pos + width], "little")
            pos += width
        if pos + size > len(script):
            return None
        ops.append((op, script[pos:pos + size]))
        pos += size
    return ops


def push_only(script: bytes) -> bool:
    ops = parse_ops(script)
    return ops is not None and all(op <= OP_16 for op, _ in ops)


def witness_program(script: bytes) -> Optional[Tuple[int, bytes]]:
    if len(script) < 4 or len(script) > 42:
        return None
    if script[0] != 0 and not 0x51 <= script[0] <= OP_16:
        return None
    if script[1] + 2 != len(script) or script[1] < 2 or script[1] > 40:
        return None
    return (0 if script[0] == 0 else script[0] - 0x50), script[2:]


def multisig_shape(script: bytes) -> Optional[Tuple[int, int]]:
    ops = parse_ops(script)
    if ops is None or len(ops) < 4 or ops[-1][0] != OP_CHECKMULTISIG:
        return None
    first, last = ops[0][0], ops[-2][0]
    if not (0x51 <= first <= OP_16 and 0x51 <= last <= OP_16):
        return None
    keys = ops[1:-2]
    if any(len(data) not in (33, 65) or op != len(data) for op, data in keys):
        return None
    need, total = first - 0x50, last - 0x50
    if total != len(keys) or need > total:
        return None
    return need, total


def classify(script: bytes) -> str:
    n = len(script)
    if n == 25 and script[:3] == bytes([0x76, 0xA9, 0x14]) and script[23:] == bytes([0x88, 0xAC]):
        return "p2pkh"
    if n == 23 and script[:2] == bytes([0xA9, 0x14]) and script[22] == 0x87:
        return "p2sh"
    prog = witness_program(script)
    if prog is not None:
        version, data = prog
        if version == 0:
            return "p2wpkh" if len(data) == 20 else "p2wsh" if len(data) == 32 else "nonstandard"
        if version == 1 and len(data) == 32:
            return "p2tr"
        if version == 1 and data == bytes([0x4E, 0x73]):
            return "p2a"
        return "witness-unknown"
    if n >= 1 and script[0] == OP_RETURN and push_only(script[1:]):
        return "op-return"
    if (n == 35 and script[0] == 33 and script[34] == 0xAC) or (n == 67 and script[0] == 65 and script[66] == 0xAC):
        return "p2pk"
    shape = multisig_shape(script)
    if shape is not None and 1 <= shape[0] <= shape[1] <= 3:
        return "multisig"
    return "nonstandard"


def varint_size(n: int) -> int:
    return 1 if n < 253 else 3 if n < 65536 else 5 if n < 4294967296 else 9


def dust_threshold(out: TxOut, dust_sat_kvb: int) -> int:
    """GetDustThreshold: spending-input size is 148 bytes, or 67 for a witness program."""
    if classify(out.script) == "op-return":
        return 0
    size = 8 + varint_size(len(out.script)) + len(out.script)
    size += 67 if witness_program(out.script) is not None else 148
    return (size * dust_sat_kvb + 999) // 1000


def is_dust(out: TxOut, dust_sat_kvb: int) -> bool:
    return out.value < dust_threshold(out, dust_sat_kvb)


def standardness(tx: Tx, vsize: int, fee: Optional[int], parent: Optional[bool],
                 prof: Dict[str, Any]) -> Tuple[Optional[str], List[int], List[str]]:
    """Return (reason or None when standard, dust output indexes, notes). The first failing rule wins."""
    notes: List[str] = []
    dust = [i for i, out in enumerate(tx.outputs) if is_dust(out, prof["dust_sat_kvb"])]
    weight = tx.base_size * 3 + tx.total_size
    reason: Optional[str] = None
    if tx.version not in prof["versions"]:
        reason = "version"
    elif weight > prof["max_weight"]:
        reason = "tx-size"
    elif tx.base_size < prof["min_non_witness_size"]:
        reason = "tx-size-small"
    else:
        for tin in tx.inputs:
            if len(tin.script_sig) > prof["max_scriptsig"]:
                reason = "scriptsig-size"
                break
            if not push_only(tin.script_sig):
                reason = "scriptsig-not-pushonly"
                break
    if reason is None:
        reason = output_reason(tx, prof)
    if reason is None and len(dust) > prof["max_dust_outputs"]:
        reason = "dust"
    if reason is None and len(dust) > 0 and fee is not None and fee != 0:
        reason = "dust"
    if reason is None and len(dust) > 0 and fee is None:
        notes.append("one dust output is standard only at fee 0; no fee given, so that rule is not checked")
    if reason is None and tx.version == 3:
        if vsize > prof["truc_vsize"]:
            reason = "truc-size"
        elif parent is True and vsize > prof["truc_child_vsize"]:
            reason = "truc-child-size"
        elif parent is None:
            notes.append("version 3 child limit needs unconfirmed_parent; not checked")
    return reason, dust, notes


def output_reason(tx: Tx, prof: Dict[str, Any]) -> Optional[str]:
    opr = prof["op_return"]
    carriers = [len(out.script) for out in tx.outputs if classify(out.script) == "op-return"]
    if any(classify(out.script) == "nonstandard" for out in tx.outputs):
        return "scriptpubkey"
    if opr["max_outputs"] is not None and len(carriers) > opr["max_outputs"]:
        return "multi-op-return"
    if opr["shared_budget"] and sum(carriers) > opr["max_bytes"]:
        return "datacarrier"
    if not opr["shared_budget"] and any(size > opr["max_bytes"] for size in carriers):
        return "datacarrier"
    return None
