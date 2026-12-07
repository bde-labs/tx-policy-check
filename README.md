# tx-policy-check

Catch wrong fee, size, dust and finality numbers before a wallet or indexer trusts them, offline and with no node.

[![Checks](https://github.com/bde-labs/tx-policy-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/tx-policy-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/tx-policy-check tx-policy-check --profile core-v31 FILE

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/tx-policy-check
tx-policy-check --profile core-v31 FILE

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/tx-policy-check.git && cd tx-policy-check
python3 -B -m tx_policy_check --profile core-v31 samples/ok_p2wpkh.json
bash check
```

Output of `python3 -B -m tx_policy_check --profile core-v31 samples/bad.json` (exit code 1):

```text
samples/bad.json: size-calc info: weight 746, vsize 187 (base 159 bytes, total 269 bytes)
samples/bad.json: size-calc error: stated weight 600 but expected 746
samples/bad.json: size-calc error: stated vsize 150 but expected 187
samples/bad.json: standardness info: output 0: p2wpkh, value 293, dust threshold 294
samples/bad.json: standardness info: output 1: p2pkh, value 545, dust threshold 546
samples/bad.json: standardness info: output 2: p2wsh, value 50000, dust threshold 330
samples/bad.json: standardness info: nonstandard under core-v31: dust
samples/bad.json: standardness error: stated dust outputs [0] but expected [0, 1]
samples/bad.json: standardness error: stated standard true but expected false
samples/bad.json: lock-times info: nLockTime 900001 is a block height; version 2
...
files: 1, errors: 5, warnings: 0
```

A teaching and regression aid on made-up data. It rechecks arithmetic and relay-policy rules, nothing else. It is not a substitute for `testmempoolaccept` on a real node, and it is not financial advice. It only reads files: no network, no node, no real transactions, keys or addresses (signatures and public keys in the samples are filler bytes, and signatures are never verified).

`tx-policy-check` reads a raw transaction (hex in a JSON file) plus the numbers a wallet or indexer says are right, and rechecks them against the relay policy of Bitcoin Core for a chosen profile. The rules are restated in original code from the Core files named in `tx_policy_check/profiles.json` (MIT licensed; none of the source is copied): `policy.h`, `policy.cpp` (`GetDustThreshold`, `IsStandardTx`), `ephemeral_policy.cpp`, `truc_policy.h`, `rbf.cpp` (`PaysForRBF`), `consensus/tx_verify.cpp` (`IsFinalTx`, `CalculateSequenceLocks`, `EvaluateSequenceLocks`), and BIP-141, BIP-68, BIP-113 and BIP-125. Source pins: Bitcoin Core master `dd96035e031e` (2026-11-26) and, for the Dec 1, 2026 re-check, master `2e5d7540a1`; tags v29.0 and v31.0 `src/policy/policy.h` for the values.

## Use

```
python3 -B -m tx_policy_check --profile core-v29|core-v31 [--json] FILE...
```

A file is a JSON object with `hex` (the transaction) and optional `fee`, `sigop_cost`, `chain` (`height` of the block that would include it, `mtp` of the block before it), `prevouts` (one `height` and `mtp_before` per input: the confirming block's height and the median time past of the block before it), `originals` (`fee`, `vsize`, `cluster` for each transaction a replacement would evict; the `vsize` is recorded but no rule uses it), `unconfirmed_parent` and `stated` (the claims to check: `weight`, `vsize`, `dust_outputs`, `standard`, `reason`, `final`, `sequence_locks_ok`, `replacement_ok`; a null or missing claim is not checked). Output is one line per finding, `error` when a stated value differs. Exit 1 if any `error`, else 0; exit 2 for invalid input (bad JSON, bad hex, a truncated transaction, trailing bytes, a segwit flag other than 0x01).

## Profiles

`tx_policy_check/profiles.json` holds `core-v29` (minimum relay and incremental 1000 sat/kvB, one OP_RETURN output of at most 83 script bytes) and `core-v31` (100 sat/kvB, a shared OP_RETURN budget of 100,000 bytes). `core-v31` also matches v32.1: `policy.h`, `truc_policy.h` and `rbf.h` have the same values there. Each value names its source file and tag.

## Checks

- `size-calc`: weight is 3 times the base size plus the total size; vsize is weight divided by 4, rounded up; with `sigop_cost`, the policy vsize uses the larger of the weight and the sigop cost times 20.
- `standardness`: classifies every output, gives its dust threshold (rate times the output size plus 148 bytes, or 67 for a witness program; dust is strictly below) and applies the first failing rule: `version`, `tx-size`, `tx-size-small`, `scriptsig-size`, `scriptsig-not-pushonly`, `scriptpubkey`, `multi-op-return`, `datacarrier`, `dust` (more than one dust output, or one with a non-zero fee), `truc-size` and `truc-child-size` (the child limit needs `unconfirmed_parent`).
- `lock-times`: decodes each nSequence (bit 31 disables, bit 22 selects 512-second units, the low 16 bits are the value, ignored below version 2), tells a height from a time at 500,000,000, and evaluates finality and sequence locks. BIP-125 signalling is informational: Core no longer requires it (since v28).
- `replacement`: rules 3 to 5 (fee at least the replaced fees; the extra fee at least the incremental feerate times the new vsize, rounded up; at most 100 distinct clusters). Rule 6 (the feerate diagram of cluster mempool) is reported as not checked offline.

## Limits

No script execution or signature checks, no Taproot control blocks, no package relay, no cluster limits, no fee estimation, no PSBT or descriptors. `MAX_TX_LEGACY_SIGOPS` needs the spent scripts and is not checked. Wallets' actual defaults were not surveyed.

## Contributing

Bug reports, new rule ideas and pull requests are welcome. Open an issue at https://github.com/bde-labs/tx-policy-check/issues or start a conversation at https://github.com/bde-labs/tx-policy-check/discussions. Please use invented data only in issues, samples and tests. Run `bash check` before you open a pull request.
