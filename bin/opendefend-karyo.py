"""Optional offline exporter. Run inside a separate Karyo analysis environment."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

LIMIT = 64 * 1024 * 1024
EXCERPT = 24000
FIELDS = ('insn_count', 'block_count', 'load_count', 'store_count', 'indirect_br_count')


def snapshot(ir):
    valid, _ = ir.verify()
    if not valid:
        raise ValueError('Karyo reported invalid LLVM IR. No report written.')
    text = ir.text
    metrics = ir.metrics
    return dict(metrics={k: getattr(metrics, k) for k in FIELDS},
                text=text[:EXCERPT], partial=len(text) > EXCERPT,
                ir_sha256=sha256(text.encode()).hexdigest())


def analyze(engine, source, expected, va, build):
    if not re.fullmatch('[0-9a-f]{64}', expected) or not 0 <= va < 2**64:
        raise ValueError('Expected a SHA-256 and preferred function VA.')
    if not re.fullmatch(r'[A-Za-z0-9._+-]{1,64}', build):
        raise ValueError('Specify a Karyo build identifier.')
    if not source.is_file():
        raise ValueError('Expected a regular file.')
    with source.open('rb') as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT or not data.startswith(b'MZ') or sha256(data).hexdigest() != expected:
        raise ValueError('Expected a matching PE copy up to 64 MiB.')
    with TemporaryDirectory() as tmp:
        # Keep the checked bytes and all native project state in private scratch.
        copy = Path(tmp) / 'image.bin'
        copy.write_bytes(data)
        project = engine.create(copy, Path(tmp) / 'workspace', discover_functions=False)
        if project.sha256.lower() != expected or project.arch not in ('x86', 'x86_64'):
            raise ValueError('Unexpected Karyo project identity.')
        if va < project.image_base or (project.arch == 'x86' and va >= 2**32):
            raise ValueError('Invalid preferred VA.')
        with project.experiment('OpenDefend'):
            ir = project.func(va).lift(opt_pipeline='mem2reg,dce', max_blocks=256)
            before = snapshot(ir)
            ir.run_passes(engine.passes.DEOBF_STANDARD_PIPELINE)
            after = snapshot(ir)
            # No commit. Karyo rolls the experiment back on context exit.
        return dict(schema='opendefend.karyo.v1', sha256=expected, arch=project.arch,
                    base=hex(project.image_base), start=hex(va), build=build,
                    at=datetime.now(timezone.utc).isoformat(), before=before, after=after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sha256', type=str.lower)
    parser.add_argument('source', type=Path)
    parser.add_argument('va', type=lambda v: int(v, 16))
    parser.add_argument('output', type=Path)
    parser.add_argument('--build', required=True, help='Karyo version or commit used')
    args = parser.parse_args()
    try:
        import karyo
        import karyo.passes
        report = analyze(karyo, args.source, args.sha256, args.va, args.build)
        with args.output.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2)
    except ImportError:
        parser.error('Run in an isolated environment with Karyo installed.')
    except (ValueError, RuntimeError, OSError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
