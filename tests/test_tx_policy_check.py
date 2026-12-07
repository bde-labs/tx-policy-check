import contextlib
import io
import os
import unittest
from typing import Any, Dict, List, Optional, Tuple

from tx_policy_check import cli, locks, policy, rbf
from tx_policy_check.checks import audit
from tx_policy_check.load import build
from tx_policy_check.model import InputError, load_profile
from tx_policy_check.tx import parse_hex, parse_tx, policy_vsize, weight_of

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
V29 = load_profile("core-v29")
V31 = load_profile("core-v31")
SIG = bytes([0x30]) + bytes([1]) * 71
PUB = bytes([2]) + bytes([6]) * 32
P2WPKH = bytes([0, 20]) + bytes([0x11]) * 20
P2WSH = bytes([0, 32]) + bytes([0x33]) * 32
P2TR = bytes([0x51, 32]) + bytes([0x44]) * 32
P2A = bytes([0x51, 2, 0x4E, 0x73])
P2PKH = bytes([0x76, 0xA9, 20]) + bytes([0x55]) * 20 + bytes([0x88, 0xAC])
P2SH = bytes([0xA9, 20]) + bytes([0x77]) * 20 + bytes([0x87])
MS1 = bytes([0x51, 33]) + PUB + bytes([0x51, 0xAE])


def varint(n: int) -> bytes:
    return bytes([n]) if n < 253 else bytes([253]) + n.to_bytes(2, "little")


def make_tx(outs: List[Tuple[int, bytes]], version: int = 2, seqs: Optional[List[int]] = None,
            locktime: int = 0, segwit: bool = True, script_sig: bytes = b"") -> bytes:
    seqs = seqs or [0xFFFFFFFD]
    raw = version.to_bytes(4, "little") + (bytes([0, 1]) if segwit else b"") + varint(len(seqs))
    for i, seq in enumerate(seqs):
        raw += bytes([0xAA]) * 32 + i.to_bytes(4, "little") + varint(len(script_sig)) + script_sig + seq.to_bytes(4, "little")
    raw += varint(len(outs))
    for value, script in outs:
        raw += value.to_bytes(8, "little") + varint(len(script)) + script
    if segwit:
        raw += (bytes([2, len(SIG)]) + SIG + bytes([len(PUB)]) + PUB) * len(seqs)
    return raw + locktime.to_bytes(4, "little")


def doc_of(raw: bytes, **extra: Any) -> Dict[str, Any]:
    data: Dict[str, Any] = {"hex": raw.hex()}
    data.update(extra)
    return build(data)


def findings(raw: bytes, prof: Dict[str, Any] = V31, **extra: Any) -> List[str]:
    return [f.line() for f in audit("t", doc_of(raw, **extra), prof)]


def reason_of(raw: bytes, prof: Dict[str, Any] = V31, fee: Optional[int] = None, parent: Optional[bool] = None) -> Optional[str]:
    tx = parse_tx(raw)
    return policy.standardness(tx, (weight_of(tx) + 3) // 4, fee, parent, prof)[0]


def run_cli(args: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


def sample(name: str) -> str:
    return os.path.join(SAMPLES, name)


class TxPolicyCheckTests(unittest.TestCase):
    def test_p2wpkh_1in_2out_weight_562_vsize_141(self) -> None:
        tx = parse_tx(make_tx([(100000, P2WPKH), (49000, P2WPKH)]))
        self.assertEqual((tx.base_size, tx.total_size), (113, 223))
        self.assertEqual(weight_of(tx), 562)
        self.assertEqual(policy_vsize(562, None, 20), 141)

    def test_legacy_tx_weight_is_4x_size(self) -> None:
        raw = make_tx([(100000, P2PKH)], segwit=False, script_sig=bytes([71]) + SIG)
        tx = parse_tx(raw)
        self.assertFalse(tx.segwit)
        self.assertEqual(weight_of(tx), 4 * len(raw))

    def test_sigop_adjusted_vsize(self) -> None:
        self.assertEqual(policy_vsize(562, 20, 20), 141)
        self.assertEqual(policy_vsize(562, 50, 20), 250)
        self.assertEqual(policy_vsize(562, 29, 20), 145)

    def test_dust_thresholds_by_type(self) -> None:
        ret = bytes([0x6A, 4]) + b"data"
        got = [policy.dust_threshold(policy.TxOut(0, s), 3000) for s in (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, P2A, ret)]
        self.assertEqual(got, [546, 540, 294, 330, 330, 240, 0])

    def test_dust_is_strictly_less_than(self) -> None:
        self.assertFalse(policy.is_dust(policy.TxOut(294, P2WPKH), 3000))
        self.assertTrue(policy.is_dust(policy.TxOut(293, P2WPKH), 3000))

    def test_two_dust_outputs_nonstandard(self) -> None:
        raw = make_tx([(293, P2WPKH), (545, P2PKH), (50000, P2WSH)])
        self.assertEqual(reason_of(raw, fee=0), "dust")
        self.assertEqual(policy.standardness(parse_tx(raw), 187, 0, None, V31)[1], [0, 1])

    def test_one_dust_output_needs_zero_fee(self) -> None:
        raw = make_tx([(0, P2A), (50000, P2WSH)])
        self.assertIsNone(reason_of(raw, fee=0))
        self.assertEqual(reason_of(raw, fee=1), "dust")
        self.assertTrue(any("no fee given" in line for line in findings(raw)))

    def test_op_return_v29_single_83_vs_v31_shared_budget(self) -> None:
        def carrier(size: int) -> bytes:
            return bytes([0x6A, 0x4D]) + (size - 4).to_bytes(2, "little") + bytes(size - 4)

        one_83 = make_tx([(0, carrier(83)), (50000, P2WPKH)])
        one_84 = make_tx([(0, carrier(84)), (50000, P2WPKH)])
        two_40 = make_tx([(0, carrier(40)), (0, carrier(40)), (50000, P2WPKH)])
        self.assertIsNone(reason_of(one_83, V29))
        self.assertEqual(reason_of(one_84, V29), "datacarrier")
        self.assertEqual(reason_of(two_40, V29), "multi-op-return")
        self.assertIsNone(reason_of(one_84, V31))
        self.assertIsNone(reason_of(two_40, V31))
        large = make_tx([(0, carrier(20000)), (50000, P2WPKH)])
        self.assertEqual(reason_of(large, V29), "datacarrier")
        self.assertIsNone(reason_of(large, V31))

    def test_version_4_nonstandard(self) -> None:
        self.assertEqual(reason_of(make_tx([(50000, P2WPKH)], version=4)), "version")
        self.assertEqual(reason_of(make_tx([(50000, P2WPKH)], version=0)), "version")
        self.assertIsNone(reason_of(make_tx([(50000, P2WPKH)], version=1)))

    def test_truc_child_over_1000_vb(self) -> None:
        small = make_tx([(50000, P2WPKH)], version=3)
        big = make_tx([(50000, P2WPKH)], version=3, script_sig=bytes([0x51]) * 800 + bytes([0x51]) * 400)
        tx_big = parse_tx(big)
        self.assertIsNone(reason_of(small, parent=True))
        self.assertGreater((weight_of(tx_big) + 3) // 4, 1000)
        self.assertEqual(reason_of(big, parent=True), "truc-child-size")
        self.assertIsNone(reason_of(big, parent=False))

    def test_sequence_decode_cases(self) -> None:
        self.assertEqual(locks.decode_sequence(0xFFFFFFFD, 2), ("disabled", 0))
        self.assertEqual(locks.decode_sequence(0xFFFFFFFE, 2), ("disabled", 0))
        self.assertEqual(locks.decode_sequence(0x0000000A, 2), ("blocks", 10))
        self.assertEqual(locks.decode_sequence(0x00400010, 2), ("seconds", 8192))
        self.assertEqual(locks.decode_sequence(0x80400010, 2), ("disabled", 0))

    def test_relative_lock_ignored_for_version_1(self) -> None:
        self.assertEqual(locks.decode_sequence(0x0000000A, 1), ("ignored", 0))
        tx = parse_tx(make_tx([(50000, P2WPKH)], version=1, seqs=[10]))
        self.assertTrue(locks.sequence_locks_ok(tx, None, None))

    def test_relative_lock_10_blocks_first_valid_at_h_plus_10(self) -> None:
        tx = parse_tx(make_tx([(50000, P2WPKH)], seqs=[10]))
        prev = [{"height": 1000, "mtp_before": 1700000000}]
        self.assertFalse(locks.sequence_locks_ok(tx, {"height": 1009, "mtp": 1800000000}, prev))
        self.assertTrue(locks.sequence_locks_ok(tx, {"height": 1010, "mtp": 1800000000}, prev))
        self.assertIsNone(locks.sequence_locks_ok(tx, None, prev))

    def test_locktime_strictly_less_than_height(self) -> None:
        tx = parse_tx(make_tx([(50000, P2WPKH)], locktime=899999, seqs=[0xFFFFFFFE]))
        self.assertTrue(locks.is_final(tx, {"height": 900000, "mtp": 1}))
        self.assertFalse(locks.is_final(tx, {"height": 899999, "mtp": 1}))

    def test_locktime_500m_is_time(self) -> None:
        self.assertEqual(locks.locktime_kind(499999999), "height")
        self.assertEqual(locks.locktime_kind(500000000), "time")
        tx = parse_tx(make_tx([(50000, P2WPKH)], locktime=1700000000, seqs=[0xFFFFFFFE]))
        self.assertTrue(locks.is_final(tx, {"height": 1, "mtp": 1700000001}))
        self.assertFalse(locks.is_final(tx, {"height": 2000000000, "mtp": 1700000000}))

    def test_all_sequence_final_ignores_locktime(self) -> None:
        tx = parse_tx(make_tx([(50000, P2WPKH)], locktime=900500, seqs=[0xFFFFFFFF, 0xFFFFFFFF]))
        self.assertTrue(locks.is_final(tx, None))
        mixed = parse_tx(make_tx([(50000, P2WPKH)], locktime=900500, seqs=[0xFFFFFFFF, 0xFFFFFFFE]))
        self.assertFalse(locks.is_final(mixed, {"height": 900000, "mtp": 1}))

    def test_rule4_v31_vs_v29(self) -> None:
        self.assertEqual(rbf.rule4_extra_fee(500, V31["incremental_sat_kvb"]), 50)
        self.assertEqual(rbf.rule4_extra_fee(500, V29["incremental_sat_kvb"]), 500)
        self.assertEqual(rbf.rule4_extra_fee(501, V31["incremental_sat_kvb"]), 51)

    def test_rule3_and_rule5(self) -> None:
        old = [{"fee": 1000, "vsize": 100, "cluster": "a"}, {"fee": 500, "vsize": 100, "cluster": "b"}]
        self.assertFalse(rbf.evaluate(1499, 100, old, V31)["rule3"])
        self.assertTrue(rbf.evaluate(1510, 100, old, V31)["ok"])
        many = [{"fee": 1, "vsize": 1, "cluster": "c%d" % i} for i in range(101)]
        self.assertFalse(rbf.evaluate(10000, 100, many, V31)["rule5"])
        same = [{"fee": 1, "vsize": 1, "cluster": "x"} for _ in range(101)]
        self.assertTrue(rbf.evaluate(10000, 100, same, V31)["rule5"])

    def test_bad_hex_exit_2(self) -> None:
        for text in ("abc", "zz", "", "02 00"):
            with self.assertRaises(InputError):
                parse_hex(text)
        code, out, err = run_cli(["--profile", "core-v31", sample("bad_hex.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith("error: "))

    def test_truncated_trailing_and_flag_exit_2(self) -> None:
        raw = make_tx([(50000, P2WPKH)])
        with self.assertRaises(InputError):
            parse_tx(raw[:-3])
        with self.assertRaises(InputError):
            parse_tx(raw + bytes([0]))
        flag = raw[:5] + bytes([2]) + raw[6:]
        with self.assertRaises(InputError):
            parse_tx(flag)

    def test_cli_clean_sample_exit_0(self) -> None:
        code, out, err = run_cli(["--profile", "core-v31", sample("ok_p2wpkh.json"), sample("ok_replace.json")])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("errors: 0, warnings: 0", out)
        self.assertTrue(all(ord(ch) < 127 for ch in out))

    def test_cli_bad_sample_exit_1(self) -> None:
        code, out, err = run_cli(["--profile", "core-v31", sample("bad.json")])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("size-calc error: stated weight 600 but expected 746", out)
        code29, _, _ = run_cli(["--profile", "core-v29", sample("ok_replace.json")])
        self.assertEqual(code29, 1)

    def test_json_output_and_usage_errors(self) -> None:
        code, out, _ = run_cli(["--profile", "core-v31", "--json", sample("ok_p2wpkh.json")])
        self.assertEqual(code, 0)
        self.assertIn('"errors": 0', out)
        for args in ([], ["--bogus"], ["--profile", "core-v30", "x"], ["--profile", "core-v31"], ["--json", "x"]):
            code, out, err = run_cli(args)
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(err, "error: " + cli.USAGE + chr(10))


if __name__ == "__main__":
    unittest.main()
