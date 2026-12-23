"""Command line: `cloudshift scan` reads an AWS account, `cloudshift translate state.json -o out` translates it."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__, ir
from .catalog import MachineCatalog
from .findings import FIT_ORDER, Fit, worst
from .generators import Options
from .importers import StateFormatError, import_aws_state
from .scan import AREAS, ScanFailed, build_policy
from .translate import translate_state, write_result


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloudshift",
        description="Translate AWS infrastructure (Terraform state) into STACKIT Terraform plus a gap report.",
    )
    p.add_argument("--version", action="version", version=f"cloudshift {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("translate", help="generate STACKIT Terraform and a gap report")
    t.add_argument("state", help="`terraform show -json` output or a terraform.tfstate file")
    t.add_argument("-o", "--out", default="out", help="output directory (default: out)")
    t.add_argument("--region", default="eu01", help="STACKIT region (default: eu01)")
    t.add_argument("--zones", help="comma-separated STACKIT zones that AWS zones a, b, c map to")
    t.add_argument("--no-routed", action="store_true", help="emit routed = false on generated networks")
    t.add_argument("--machine-types", help="YAML catalog of STACKIT machine types; write literal names instead of looking them up in Terraform")

    s = sub.add_parser("scan", help="read a live AWS account (read-only) and write it as a state file for `translate`")
    s.add_argument("--region", help="the AWS region to read (default: the region of your AWS profile)")
    s.add_argument("--profile", help="the AWS profile to use (default: the usual AWS credential chain)")
    s.add_argument("-o", "--out", default="scan.json", help="file to write (default: scan.json)")
    s.add_argument("--skip", action="append", default=[], metavar="AREA",
                   help=f"leave out an area; repeatable. Areas: {', '.join(AREAS)}")
    s.add_argument("--include-user-data", action="store_true",
                   help="also read instance user data. It often holds passwords or keys, so it is off by default")
    s.add_argument("--print-policy", action="store_true",
                   help="print the IAM policy that allows exactly the calls this scan makes, and exit (no AWS access needed)")

    i = sub.add_parser("inspect", help="print the canonical model as JSON")
    i.add_argument("state")

    sub.add_parser("schema", help="print the JSON Schema of the canonical model")
    return p


def _cmd_translate(args: argparse.Namespace) -> int:
    options = Options(region=args.region, routed_networks=not args.no_routed)
    if args.zones:
        options.zones = tuple(z.strip() for z in args.zones.split(",") if z.strip())
    if args.machine_types:
        options.machine_types = MachineCatalog.from_file(args.machine_types)

    result = translate_state(args.state, options)
    written = write_result(result, args.out)

    by_address: dict[str, list[Fit]] = {}
    for f in result.findings:
        by_address.setdefault(f.source_address, []).append(f.fit)
    counts = Counter(worst(v) for v in by_address.values())
    generated = len(result.model.nodes)

    print(f"Read {len(by_address)} AWS resources from {args.state}")
    print(f"Generated code for {generated}; wrote {len(written)} files to {args.out}/")
    print("  " + ", ".join(f"{counts.get(f, 0)} {f.value}" for f in FIT_ORDER))
    needed = [v.name for v in result.output.variables if v.needs_input]
    if needed:
        print(f"You must set {len(needed)} variable(s): {', '.join(needed)}")
    print(f"Read {args.out}/GAP_REPORT.md before applying anything.")
    return 0


def _skipped_areas(args: argparse.Namespace) -> tuple[str, ...]:
    skip = tuple(a.strip() for item in args.skip for a in item.split(",") if a.strip())
    unknown = [a for a in skip if a not in AREAS]
    if unknown:
        raise ScanFailed(f"unknown area(s) to skip: {', '.join(unknown)} (areas: {', '.join(AREAS)})")
    return skip


def _aws_session(profile: str | None):  # type: ignore[no-untyped-def]
    try:
        import boto3
    except ImportError:
        raise ScanFailed("the live scan needs the AWS library: pip install 'cloudshift[aws]'") from None
    from botocore.exceptions import ProfileNotFound

    try:
        return boto3.Session(profile_name=profile)
    except ProfileNotFound as exc:
        raise ScanFailed(str(exc)) from exc


def _cmd_scan(args: argparse.Namespace) -> int:
    skip = _skipped_areas(args)
    if args.print_policy:
        areas = [a for a in AREAS if a not in skip]
        print(json.dumps(build_policy(areas, args.include_user_data), indent=2))
        return 0
    from .scan import caller_account, scan_aws

    session = _aws_session(args.profile)
    region = args.region or session.region_name
    if not region:
        raise ScanFailed("no region: pass --region, or set one in your AWS profile")
    account = caller_account(session, region)
    print(f"Reading AWS account ...{account[-4:]} in {region}. Only Describe, List and Get calls are made; nothing is changed.")
    document = scan_aws(session, region, skip=skip, include_user_data=args.include_user_data)
    Path(args.out).write_text(json.dumps(document, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")

    meta = document["cloudshift_scan"]
    print(f"Found {len(document['values']['root_module']['resources'])} resources of {len(meta['resource_types'])} kinds; wrote {args.out}")
    for problem in meta["problems"][:10]:
        where = problem["address"] or "a whole listing"
        print(f"  could not read: {where} ({problem['call']}: {problem['code']})", file=sys.stderr)
    if len(meta["problems"]) > 10:
        print(f"  ... and {len(meta['problems']) - 10} more; all are in the file and in the report", file=sys.stderr)
    note = "It lists account ids and ARNs: treat it as confidential."
    if args.include_user_data:
        note += " It also holds instance user data, which can contain secrets."
    print(note)
    print(f"Next: cloudshift translate {args.out} -o out")
    if meta["problems"]:
        print(f"{len(meta['problems'])} read(s) failed, so the scan is incomplete. Give the scanning identity the policy from "
              "`cloudshift scan --print-policy` and scan again.", file=sys.stderr)
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.cmd == "scan":
            return _cmd_scan(args)
        if args.cmd == "translate":
            return _cmd_translate(args)
        if args.cmd == "inspect":
            print(import_aws_state(args.state).model_dump_json(indent=2))
            return 0
        if args.cmd == "schema":
            import json

            print(json.dumps(ir.InfraModel.model_json_schema(), indent=2))
            return 0
    except (StateFormatError, ScanFailed, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
