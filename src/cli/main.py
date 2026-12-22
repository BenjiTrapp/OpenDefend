import sys
import subprocess
import argparse
import csv
import json
from pathlib import Path

from src.providers.endpoint import FIELDS
from src.core.cases import investigate
from src.server.report import render


def verify_command(argv):
    from src.harnesses.integrity import verify
    parser = argparse.ArgumentParser(prog='opendefend verify', description='Verify a case bundle')
    parser.add_argument('folder', type=Path)
    parser.add_argument('--manifest-sha256', help='Independently retained manifest digest')
    args = parser.parse_args(argv)
    try:
        result = verify(args.folder, args.manifest_sha256)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    if not result['ok']:
        raise SystemExit(1)


def main():
    if sys.argv[1:2] == ['verify'] and (len(sys.argv) < 3 or len(sys.argv[2]) != 64 or Path(sys.argv[2]).is_dir()):
        return verify_command(sys.argv[2:])
    if sys.argv[1:2] == ["integration"] and (len(sys.argv) < 3 or len(sys.argv[2]) != 64):
        from src.cli.bridges import run
        return run(sys.argv[2:])
    parser = argparse.ArgumentParser(description='OpenDefend · local case analysis')
    parser.add_argument('case_id')
    parser.add_argument('sha256')
    inputs = ('splunk', 'tdc', 'rea', *FIELDS)
    for name in inputs:
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--html', type=Path, help='New HTML handoff report')
    parser.add_argument('--bundle', type=Path, help='Create a new private case directory')
    parser.add_argument('--workspace', type=Path, help='Preserve an exported case and its analyst records')
    parser.add_argument('--journal', type=Path, help='Reversing and forensic observations in JSONL')
    parser.add_argument('--evidence', type=Path, action='append', default=[], help='Preserve a file without executing it')
    capture = parser.add_mutually_exclusive_group()
    capture.add_argument('--browser', dest='browser', action='store_const', const='required',
                         help='Require a browser screenshot in addition to the evidence pages')
    capture.add_argument('--no-browser', dest='browser', action='store_const', const='off',
                         help='Skip automatic Playwright capture')
    parser.set_defaults(browser='auto')
    parser.add_argument('--collect', type=Path, help='Dedicated tool output folder for automatic collection')
    parser.add_argument('--watch-seconds', type=int, default=0, help='Poll exports for 0 to 86400 seconds')
    parser.add_argument('--analyst', default='Unassigned')
    parser.add_argument('--tool', default='Unspecified tool')
    parser.add_argument('--tool-version', default='Unknown')
    parser.add_argument('--kind', choices=('forensics','reversing'), default='forensics')
    args = parser.parse_args()
    if not 0 <= args.watch_seconds <= 86400 or (args.watch_seconds and not args.collect):
        parser.error('--watch-seconds requires --collect and must be between 0 and 86400')
    if not args.bundle and (args.workspace or args.browser != 'auto' or args.journal or args.evidence or args.collect):
        parser.error('Collection, browser capture and evidence preservation require --bundle')
    try:
        sources = {k: v.read_bytes() for k, v in vars(args).items()
                   if k in inputs and v is not None}
        case = investigate(args.case_id, args.sha256, allow_empty=bool(args.bundle), **sources)
        if args.bundle:
            from src.harnesses.bundle import bundle
            collection = None
            if args.collect:
                collection = dict(folder=args.collect, seconds=args.watch_seconds, kind=args.kind,
                                  tool=args.tool.strip(), version=args.tool_version.strip(), analyst=args.analyst.strip())
                if not all(collection[k] for k in ('tool','version','analyst')):
                    parser.error('Collector metadata cannot be blank')
            case = bundle(args.bundle, case, sources, args.evidence, args.journal,
                          args.browser, args.workspace, collection)
            from src.harnesses.integrity import file_hash
            manifest = args.bundle/'manifest.json'
            status = json.loads(manifest.read_bytes())['browser']['status']
            print(f"Browser screenshot: {status}. Manifest SHA-256: {file_hash(manifest)}", file=sys.stderr)
        if args.html:
            page = render(case)
            with args.html.open('x', encoding='utf-8') as output:
                output.write(page)
        print(json.dumps(case, indent=2))
    except (ImportError, subprocess.SubprocessError, ValueError, OSError, csv.Error, OverflowError) as error:
        parser.error(str(error))
