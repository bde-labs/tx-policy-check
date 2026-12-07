from typing import List, Optional

from .model import InputError

HEX_DIGITS = "0123456789abcdefABCDEF"


class TxIn:
    def __init__(self, script_sig: bytes, sequence: int, witness: List[bytes]) -> None:
        self.script_sig = script_sig
        self.sequence = sequence
        self.witness = witness


class TxOut:
    def __init__(self, value: int, script: bytes) -> None:
        self.value = value
        self.script = script


class Tx:
    def __init__(self, version: int, inputs: List[TxIn], outputs: List[TxOut], locktime: int,
                 segwit: bool, base_size: int, total_size: int) -> None:
        self.version = version
        self.inputs = inputs
        self.outputs = outputs
        self.locktime = locktime
        self.segwit = segwit
        self.base_size = base_size
        self.total_size = total_size


def parse_hex(text: str) -> bytes:
    if len(text) == 0 or len(text) % 2 == 1 or any(ch not in HEX_DIGITS for ch in text):
        raise InputError("hex is empty, has an odd length or has a non-hex character")
    return bytes.fromhex(text)


class Reader:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.raw):
            raise InputError("truncated transaction")
        chunk = self.raw[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def number(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def varint(self) -> int:
        first = self.take(1)[0]
        if first < 253:
            return first
        width = {253: 2, 254: 4, 255: 8}[first]
        value = self.number(width)
        if value < {2: 253, 4: 65536, 8: 4294967296}[width]:
            raise InputError("non-canonical compact size")
        return value


def parse_tx(raw: bytes) -> Tx:
    rd = Reader(raw)
    version = rd.number(4)
    segwit = False
    if len(raw) > 4 and raw[4] == 0:
        rd.take(1)
        if rd.take(1)[0] != 1:
            raise InputError("segwit flag byte must be 0x01")
        segwit = True
    inputs: List[TxIn] = []
    for _ in range(rd.varint()):
        rd.take(36)
        script_sig = rd.take(rd.varint())
        inputs.append(TxIn(script_sig, rd.number(4), []))
    outputs: List[TxOut] = []
    for _ in range(rd.varint()):
        value = rd.number(8)
        outputs.append(TxOut(value, rd.take(rd.varint())))
    if not inputs:
        raise InputError("transaction has no inputs")
    if not outputs:
        raise InputError("transaction has no outputs")
    witness_bytes = 0
    if segwit:
        start = rd.pos
        for tin in inputs:
            for _ in range(rd.varint()):
                tin.witness.append(rd.take(rd.varint()))
        witness_bytes = rd.pos - start
        if all(len(tin.witness) == 0 for tin in inputs):
            raise InputError("segwit transaction with only empty witnesses")
    locktime = rd.number(4)
    if rd.pos != len(raw):
        raise InputError("trailing bytes after transaction")
    base = len(raw) - witness_bytes - (2 if segwit else 0)
    return Tx(version, inputs, outputs, locktime, segwit, base, len(raw))


def weight_of(tx: Tx) -> int:
    return tx.base_size * 3 + tx.total_size


def vsize_of(weight: int) -> int:
    return (weight + 3) // 4


def policy_vsize(weight: int, sigop_cost: Optional[int], bytes_per_sigop: int) -> int:
    if sigop_cost is None:
        return vsize_of(weight)
    return vsize_of(max(weight, sigop_cost * bytes_per_sigop))
