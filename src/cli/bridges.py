import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets

from src.providers.workspace import quality, stamp, sync


def deploy(folder, owner, plan):
    if not folder.is_dir() or not owner.strip():
        raise ValueError('An existing destination directory and owner are required')
    marker = secrets.token_hex(12)
    target = folder / ('reference-' + marker + '.txt')
    body = ('Synthetic reference document\nReference ' + marker + '\n').encode()
    with target.open('xb') as output:
        output.write(body)
    return dict(kind='decoy', created=stamp(), owner=owner, plan=plan, file=target.name,
                sha256=hashlib.sha256(body).hexdigest())


def run(argv):
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog='opendefend integration')
    subs = parser.add_subparsers(dest='command', required=True)
    mitre = subs.add_parser('mitre')
    mitre.add_argument('--from-dir', type=Path)
    bh = subs.add_parser('bloodhound')
    bh.add_argument('origin')
    bh.add_argument('environment')
    decoy = subs.add_parser('decoy')
    decoy.add_argument('folder', type=Path)
    decoy.add_argument('--owner', required=True)
    decoy.add_argument('--plan', choices=['OD-DF-01', 'OD-DF-02', 'OD-DF-03'], required=True)
    for sub in (mitre, bh, decoy):
        sub.add_argument('-o', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'mitre':
            result = sync(args.from_dir)
        elif args.command == 'bloodhound':
            result = quality(args.origin, args.environment, os.getenv('BLOODHOUND_TOKEN'))
        with args.o.open('x', encoding='utf-8') as out:
            try:
                if args.command == 'decoy':
                    result = deploy(args.folder, args.owner, args.plan)
                json.dump(result, out, ensure_ascii=False)
            except Exception:
                args.o.unlink(missing_ok=True)
                raise
    except (OSError, ValueError, ImportError, KeyError) as error:
        parser.error(str(error))
