from typing import Any, Dict, List


def rule4_extra_fee(vsize: int, incremental_sat_kvb: int) -> int:
    """Rule 4: the new transaction must pay the incremental relay feerate for its own size, rounded up."""
    return (vsize * incremental_sat_kvb + 999) // 1000


def evaluate(fee: int, vsize: int, originals: List[Dict[str, Any]], prof: Dict[str, Any]) -> Dict[str, Any]:
    old_fees = sum(o["fee"] for o in originals)
    clusters = len(set(o["cluster"] for o in originals))
    need = rule4_extra_fee(vsize, prof["incremental_sat_kvb"])
    rule3 = fee >= old_fees
    rule4 = fee - old_fees >= need
    rule5 = clusters <= prof["max_replacement_candidates"]
    return {"old_fees": old_fees, "clusters": clusters, "need": need,
            "rule3": rule3, "rule4": rule4, "rule5": rule5, "ok": rule3 and rule4 and rule5}
