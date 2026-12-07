from typing import Any, Dict, List, Optional

from . import locks, policy, rbf
from .model import Finding
from .tx import Tx, policy_vsize, vsize_of, weight_of


def compare(out: List[Finding], name: str, check: str, what: str, stated: Any, expected: Any) -> None:
    if stated is not None and stated != expected:
        out.append(Finding(name, check, "error", "stated %s %s but expected %s" % (what, show(stated), show(expected))))


def show(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "none" if value is None else str(value)


def audit(name: str, doc: Dict[str, Any], prof: Dict[str, Any]) -> List[Finding]:
    out: List[Finding] = []
    tx: Tx = doc["tx"]
    stated: Dict[str, Any] = doc["stated"]
    weight = weight_of(tx)
    vsize = policy_vsize(weight, doc["sigop_cost"], prof["bytes_per_sigop"])
    # size-calc
    text = "weight %d, vsize %d (base %d bytes, total %d bytes)" % (weight, vsize_of(weight), tx.base_size, tx.total_size)
    if doc["sigop_cost"] is not None:
        text += "; policy vsize %d with sigop cost %d" % (vsize, doc["sigop_cost"])
    out.append(Finding(name, "size-calc", "info", text))
    compare(out, name, "size-calc", "weight", stated.get("weight"), weight)
    compare(out, name, "size-calc", "vsize", stated.get("vsize"), vsize)
    # standardness
    reason, dust, notes = policy.standardness(tx, vsize, doc["fee"], doc["unconfirmed_parent"], prof)
    for i, o in enumerate(tx.outputs):
        out.append(Finding(name, "standardness", "info", "output %d: %s, value %d, dust threshold %d" % (
            i, policy.classify(o.script), o.value, policy.dust_threshold(o, prof["dust_sat_kvb"]))))
    for note in notes:
        out.append(Finding(name, "standardness", "info", note))
    out.append(Finding(name, "standardness", "info", "standard under %s" % prof["name"] if reason is None
                       else "nonstandard under %s: %s" % (prof["name"], reason)))
    compare(out, name, "standardness", "dust outputs", sorted(stated["dust_outputs"]) if "dust_outputs" in stated else None, dust)
    compare(out, name, "standardness", "standard", stated.get("standard"), reason is None)
    compare(out, name, "standardness", "reason", stated.get("reason"), reason)
    fee = doc["fee"]
    if fee is not None and fee * 1000 < prof["min_relay_sat_kvb"] * vsize:
        out.append(Finding(name, "standardness", "warning", "fee %d is below the minimum relay fee of %d sat/kvB for %d vB" % (
            fee, prof["min_relay_sat_kvb"], vsize)))
    # lock-times
    out.append(Finding(name, "lock-times", "info", "nLockTime %d is a block %s; version %d" % (
        tx.locktime, locks.locktime_kind(tx.locktime), tx.version)))
    for i, tin in enumerate(tx.inputs):
        out.append(Finding(name, "lock-times", "info", "input %d: sequence 0x%08x, %s" % (
            i, tin.sequence, locks.describe(tin.sequence, tx.version))))
    out.append(Finding(name, "lock-times", "info", "BIP-125 signal: %s (informational; Core does not require it since v28)" % (
        "yes" if locks.signals_replacement(tx) else "no")))
    final = locks.is_final(tx, doc["chain"])
    seq_ok = locks.sequence_locks_ok(tx, doc["chain"], doc["prevouts"])
    if final is None:
        out.append(Finding(name, "lock-times", "info", "finality not evaluated: chain is needed"))
    if seq_ok is None:
        out.append(Finding(name, "lock-times", "info", "sequence locks not evaluated: chain and prevouts are needed"))
    compare(out, name, "lock-times", "final", stated.get("final"), final)
    compare(out, name, "lock-times", "sequence_locks_ok", stated.get("sequence_locks_ok"), seq_ok)
    # replacement
    result: Optional[Dict[str, Any]] = None
    if doc["originals"] is not None:
        result = rbf.evaluate(fee or 0, vsize, doc["originals"], prof)
        out.append(Finding(name, "replacement", "info", "rule 3 %s: fee %d against %d replaced; rule 4 %s: extra %d, needs %d; rule 5 %s: %d clusters, limit %d" % (
            "ok" if result["rule3"] else "fails", fee or 0, result["old_fees"], "ok" if result["rule4"] else "fails",
            (fee or 0) - result["old_fees"], result["need"], "ok" if result["rule5"] else "fails", result["clusters"],
            prof["max_replacement_candidates"])))
        out.append(Finding(name, "replacement", "info", "rule 6 (feerate diagram, cluster mempool): not checked offline"))
    elif stated.get("replacement_ok") is not None:
        out.append(Finding(name, "replacement", "info", "replacement not evaluated: originals are needed"))
    compare(out, name, "replacement", "replacement_ok", stated.get("replacement_ok"), None if result is None else result["ok"])
    return out
