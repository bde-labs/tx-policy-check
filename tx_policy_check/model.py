import json
import os
from typing import Any, Dict, List

MAX_BYTES = 1000000
NAMES = ("core-v29", "core-v31")
PROFILE_INTS = ("min_relay_sat_kvb", "incremental_sat_kvb", "dust_sat_kvb", "max_weight", "min_non_witness_size",
                "max_scriptsig", "max_dust_outputs", "truc_vsize", "truc_child_vsize", "max_replacement_candidates",
                "bytes_per_sigop")


class InputError(Exception):
    """Bad input: the command line prints one stderr line and exits 2."""


class Finding:
    def __init__(self, file: str, check: str, severity: str, message: str) -> None:
        self.file = file
        self.check = check
        self.severity = severity
        self.message = message

    def line(self) -> str:
        return "%s: %s %s: %s" % (self.file, self.check, self.severity, self.message)

    def as_dict(self) -> Dict[str, str]:
        return {"file": self.file, "check": self.check, "severity": self.severity, "message": self.message}


def is_int(value: Any) -> bool:
    return type(value) is int


def read_json(path: str) -> Any:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("%s: cannot read file" % path)
    if len(raw) > MAX_BYTES:
        raise InputError("%s: larger than %d bytes" % (path, MAX_BYTES))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("%s: not valid UTF-8" % path)
    try:
        return json.loads(text)
    except ValueError:
        raise InputError("%s: invalid JSON" % path)


def load_profile(name: str) -> Dict[str, Any]:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profiles.json")
    data = read_json(path)
    prof = data.get(name) if isinstance(data, dict) else None
    if not isinstance(prof, dict):
        raise InputError("profiles.json: missing profile %s" % name)
    for key in PROFILE_INTS:
        if not is_int(prof.get(key)) or prof[key] < 0:
            raise InputError("profiles.json: bad value for %s" % key)
    opr = prof.get("op_return")
    if not isinstance(opr, dict) or not is_int(opr.get("max_bytes")) or not isinstance(opr.get("shared_budget"), bool):
        raise InputError("profiles.json: bad value for op_return")
    if opr.get("max_outputs") is not None and not is_int(opr["max_outputs"]):
        raise InputError("profiles.json: bad value for op_return")
    versions = prof.get("versions")
    if not isinstance(versions, list) or not versions or not all(is_int(v) for v in versions):
        raise InputError("profiles.json: bad value for versions")
    prof["name"] = name
    return prof


def count(findings: List[Finding], severity: str) -> int:
    return sum(1 for f in findings if f.severity == severity)
