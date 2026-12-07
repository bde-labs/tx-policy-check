import json
import sys
from typing import Any, Dict, List

from .checks import audit
from .load import load_file
from .model import NAMES, Finding, InputError, count, load_profile

USAGE = "expected --profile core-v29|core-v31 [--json] FILE..."


def parse_args(argv: List[str]) -> Dict[str, Any]:
    profile = None
    as_json = False
    files: List[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--profile":
            if profile is not None or i + 1 >= len(argv) or argv[i + 1] not in NAMES:
                raise InputError(USAGE)
            profile = argv[i + 1]
            i += 1
        elif arg == "--json":
            if as_json:
                raise InputError(USAGE)
            as_json = True
        elif arg == "" or arg.startswith("--"):
            raise InputError(USAGE)
        else:
            files.append(arg)
        i += 1
    if profile is None or not files:
        raise InputError(USAGE)
    return {"profile": profile, "json": as_json, "files": files}


def run(args: Dict[str, Any]) -> List[Finding]:
    prof = load_profile(args["profile"])
    findings: List[Finding] = []
    for path in args["files"]:
        findings.extend(audit(path, load_file(path), prof))
    return findings


def main(argv: List[str]) -> int:
    try:
        args = parse_args(argv)
        findings = run(args)
    except InputError as err:
        print("error: %s" % err, file=sys.stderr)
        return 2
    errors, warnings = count(findings, "error"), count(findings, "warning")
    if args["json"]:
        print(json.dumps({"files": len(args["files"]), "errors": errors, "warnings": warnings,
                          "findings": [f.as_dict() for f in findings]}, indent=2, sort_keys=True))
    else:
        for f in findings:
            print(f.line())
        print("files: %d, errors: %d, warnings: %d" % (len(args["files"]), errors, warnings))
    return 1 if errors else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:])
