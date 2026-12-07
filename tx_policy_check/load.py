from typing import Any, Dict, List, Optional

from .model import InputError, is_int, read_json
from .tx import Tx, parse_hex, parse_tx

KEYS = ("hex", "fee", "sigop_cost", "chain", "prevouts", "originals", "unconfirmed_parent", "stated")
STATED_INTS = ("weight", "vsize")
STATED_BOOLS = ("standard", "final", "sequence_locks_ok", "replacement_ok")
STATED_KEYS = STATED_INTS + STATED_BOOLS + ("dust_outputs", "reason")
LIMIT = 9007199254740991


def need_int(value: Any, what: str, low: int = 0) -> int:
    if not is_int(value) or value < low or value > LIMIT:
        raise InputError("%s must be an integer from %d to %d" % (what, low, LIMIT))
    return value


def need_ascii(value: Any, what: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 64 or any(not 32 <= ord(ch) < 127 for ch in value):
        raise InputError("%s must be 1 to 64 printable ASCII characters" % what)
    return value


def need_dict(value: Any, what: str, keys: List[str]) -> Dict[str, Any]:
    if not isinstance(value, dict) or sorted(value.keys()) != sorted(keys):
        raise InputError("%s must be an object with exactly the keys %s" % (what, ", ".join(keys)))
    return value


def load_file(path: str) -> Dict[str, Any]:
    raw = read_json(path)
    try:
        return build(raw)
    except InputError as err:
        raise InputError("%s: %s" % (path, err))


def build(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise InputError("top level must be an object")
    for key in raw:
        if key not in KEYS:
            raise InputError("unknown key %s" % key)
    if "hex" not in raw or not isinstance(raw["hex"], str):
        raise InputError("hex must be a string")
    tx = parse_tx(parse_hex(raw["hex"]))
    doc: Dict[str, Any] = {"tx": tx}
    for key in ("fee", "sigop_cost"):
        doc[key] = None if raw.get(key) is None else need_int(raw[key], key)
    doc["chain"] = None
    if raw.get("chain") is not None:
        chain = need_dict(raw["chain"], "chain", ["height", "mtp"])
        doc["chain"] = {k: need_int(chain[k], "chain." + k) for k in ("height", "mtp")}
    doc["prevouts"] = prevouts_of(raw.get("prevouts"), tx)
    doc["originals"] = originals_of(raw.get("originals"), doc["fee"])
    parent = raw.get("unconfirmed_parent")
    if parent is not None and not isinstance(parent, bool):
        raise InputError("unconfirmed_parent must be true, false or null")
    doc["unconfirmed_parent"] = parent
    doc["stated"] = stated_of(raw.get("stated"))
    return doc


def prevouts_of(value: Any, tx: Tx) -> Optional[List[Dict[str, int]]]:
    if value is None:
        return None
    if not isinstance(value, list) or len(value) != len(tx.inputs):
        raise InputError("prevouts must have one entry per input")
    out: List[Dict[str, int]] = []
    for item in value:
        item = need_dict(item, "a prevouts entry", ["height", "mtp_before"])
        out.append({k: need_int(item[k], "prevouts." + k) for k in ("height", "mtp_before")})
    return out


def originals_of(value: Any, fee: Optional[int]) -> Optional[List[Dict[str, Any]]]:
    if value is None:
        return None
    if not isinstance(value, list) or not 1 <= len(value) <= 1000:
        raise InputError("originals must be a list of 1 to 1000 entries")
    if fee is None:
        raise InputError("originals need fee")
    out: List[Dict[str, Any]] = []
    for item in value:
        item = need_dict(item, "an originals entry", ["fee", "vsize", "cluster"])
        out.append({"fee": need_int(item["fee"], "originals.fee"), "vsize": need_int(item["vsize"], "originals.vsize", 1),
                    "cluster": need_ascii(item["cluster"], "originals.cluster")})
    return out


def stated_of(value: Any) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InputError("stated must be an object")
    for key, item in value.items():
        if key not in STATED_KEYS:
            raise InputError("unknown key stated.%s" % key)
        if item is None:
            continue
        if key in STATED_INTS:
            need_int(item, "stated." + key)
        elif key in STATED_BOOLS:
            if not isinstance(item, bool):
                raise InputError("stated.%s must be true or false" % key)
        elif key == "reason":
            need_ascii(item, "stated.reason")
        elif not isinstance(item, list) or not all(is_int(i) and i >= 0 for i in item):
            raise InputError("stated.dust_outputs must be a list of output indexes")
    return value
