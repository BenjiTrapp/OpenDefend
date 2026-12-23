"""Generate a private, reproducible case directory from captured inputs."""
import base64
import hashlib
import io
import platform
import json
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

from src.server.report import render
from src.harnesses.capture import collect, preserve, capture_report
from src.harnesses.integrity import inventory as file_inventory
from src.providers.workspace import stamp
from src.providers.endpoint import timestamp

ROOT = Path(__file__).resolve().parents[2]


def hashed(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def analysis_log(raw, sha, *, workspace=False):
    entries = []
    for line, text in enumerate(raw.decode('utf-8-sig').splitlines(), 1):
        if not text.strip():
            continue
        row = json.loads(text)
        fields = ('time', 'analyst', 'tool', 'version', 'action', 'location', 'observation', 'limitations')
        if (not isinstance(row, dict) or (row.get('sha256') != sha and not (workspace and row.get('scope')=='case' and row.get('sha256')==''))
                or row.get('type') not in ('reversing', 'forensics')
                or not all(isinstance(row.get(k), str) and row[k].strip() for k in fields)):
            raise ValueError(f'Invalid journal entry or sample mismatch at line {line}')
        entries.append(dict(row, utc=timestamp(row['time']), line=line))
    return sorted(entries, key=lambda x: x['utc'])


def snapshots(case, output):
    """Render evidence sheets independently of an installed desktop."""
    from PIL import Image, ImageDraw, ImageFont
    font = ImageFont.load_default(size=20)
    for name in ('DejaVuSansMono.ttf', 'NotoSansMono-Regular.ttf', 'Consolas.ttf'):
        try:
            font = ImageFont.truetype(name, 19)
            break
        except OSError:
            continue
    captured = stamp()
    records = case['production'] or {}
    blocks = [('Sources', records.get('sources', {})), ('Production', records.get('events', [])),
              ('Lab', case['artifacts']), ('Analysis', case.get('journal', [])),
              ('Findings', case.get('notes')), ('Assessments', case.get('assessments')),
              ('Files', case['inventory'])]
    lines = []
    for title, block in blocks:
        if not block:
            continue
        lines.append('## ' + title)
        for obj in block if isinstance(block, list) else [block]:
            lines.extend(textwrap.wrap(json.dumps(obj, ensure_ascii=True), width=96))
    if not lines:
        lines.append('No evidence supplied. Query preparation only.')
    pages = [lines[i:i+30] for i in range(0, len(lines), 30)]
    for index, content in enumerate(pages, 1):
        image = Image.new('RGB', (1320, 1080), '#f3f6fa')
        draw = ImageDraw.Draw(image)
        draw.rectangle((0, 0, 1320, 165), fill='#102535')
        labels = [f'OpenDefend   /   EVIDENCE   /   {index} of {len(pages)}',
                  'Case  ' + json.dumps(case['case_id'])[:90], 'SHA-256  ' + case['sha256'], captured]
        for i, label in enumerate(labels):
            draw.text((40, 16+35*i), label, font=font, fill='#94f2dc' if not i else 'white')
        for i, line in enumerate(content):
            draw.text((40, 188+28*i), line, font=font, fill='#00675e' if line.startswith('##') else '#172c40')
        draw.text((40, 1040), 'Derived evidence view. Verify the source files against manifest.json.', font=font, fill='#405871')
        image.save(output / f'evidence-{index:04}.png')


def preserve_screenshots(saved, evidence):
    from PIL import Image

    for index, shot in enumerate(saved.get('screenshots', []), 1):
        if not isinstance(shot, dict) or not isinstance(shot.get('data'), str):
            raise ValueError('Invalid screenshot')
        prefix, _, encoded = shot['data'].partition(',')
        formats = {'data:image/png;base64': 'PNG', 'data:image/jpeg;base64': 'JPEG'}
        if prefix not in formats or len(encoded) > 2796204:
            raise ValueError('Expected a PNG or JPEG up to 2 MiB')
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) > 2 * 1024**2 or hashed(raw) != shot.get('sha256'):
            raise ValueError('Screenshot size or SHA-256 mismatch')
        with Image.open(io.BytesIO(raw), formats=[formats[prefix]]) as image:
            image.verify()
        name = f"screen-{index:04}.{formats[prefix].lower()}"
        (evidence / name).write_bytes(raw)
        yield dict(file=name, size=len(raw), sha256=hashed(raw), source=shot.get('tool'),
                   location=shot.get('location'), observation=shot.get('observation'),
                   attached_utc=shot.get('at'), report=shot.get('report'))


def bundle(target, case, sources, attachments=(), journal=None, browser='auto', workspace=None, collection=None):
    target = target.absolute()
    if target.exists() or target.is_symlink():
        raise ValueError('Choose a new bundle directory')
    stage = Path(tempfile.mkdtemp(prefix='.opendefend-', dir=target.parent))
    try:
        audit = []
        def record(action, **details):
            audit.append(dict(utc=stamp(), action=action, **details))

        record('Start bundle', case_id=case['case_id'], python=platform.python_version(),
               sha256=case['sha256'])
        evidence = stage / 'inputs'
        evidence.mkdir()
        inventory = []
        for source, data in sources.items():
            name = source + ('.json' if source in ('rea', 'tdc') else '.csv')
            (evidence / name).write_bytes(data)
            inventory.append(dict(file=name, size=len(data), sha256=hashed(data)))
        for index, path in enumerate(attachments, 1):
            inventory.append(preserve(path, evidence/f'attachment-{index:04}.bin'))
        entries = []
        if workspace:
            data = workspace.read_bytes()
            saved = json.loads(data)
            if (not isinstance(saved, dict) or saved.get('case_id') != case['case_id']
                    or saved.get('sha256') != case['sha256']):
                raise ValueError('Workspace ID or SHA-256 mismatch')
            for field in ('notes', 'assessments', 'journal', 'tasks', 'lab_reports', 'queries', 'screenshots', 'workflows'):
                if not isinstance(saved.get(field, []), list):
                    raise ValueError('Invalid workspace field: ' + field)
            case = dict(case)
            for field in ('notes', 'assessments', 'priority', 'status', 'tasks', 'lab_reports', 'queries', 'screenshots', 'workflows'):
                if field in saved:
                    case[field] = saved[field]
            inventory.extend(preserve_screenshots(saved, evidence))
            entries = analysis_log(b'\n'.join(json.dumps(e).encode() for e in saved.get('journal', [])),
                                   case['sha256'], workspace=True)
            (evidence / 'workspace.json').write_bytes(data)
            inventory.append(dict(file='workspace.json', size=len(data), sha256=hashed(data)))
        if journal:
            data = journal.read_bytes()
            entries.extend(analysis_log(data, case['sha256']))
            entries.sort(key=lambda e: e['utc'])
            (evidence / 'journal.jsonl').write_bytes(data)
            inventory.append(dict(file='journal.jsonl', size=len(data), sha256=hashed(data)))
        if collection:
            captured, automatic = collect(collection, evidence, case['sha256'], record)
            inventory.extend(captured)
            entries.extend(automatic)
            entries.sort(key=lambda e: e['utc'])
        for item in inventory:
            record('Preserve input', **item)
        record('Collect normalized analysis', events=len((case['production'] or {}).get('events', [])),
               lab_sources=list(case['artifacts']), journal_entries=len(entries))
        case = dict(case, inventory=inventory, journal=entries)
        with (stage/'journal.jsonl').open('x', encoding='utf-8') as ledger:
            for entry in entries:
                ledger.write(json.dumps(entry, ensure_ascii=False)+'\n')
        queries = stage / 'queries'
        queries.mkdir()
        generated = subprocess.run(['node', str(ROOT/'web/drafts.cjs'), case['sha256']],
                                   capture_output=True, check=True, timeout=30)
        case['drafts'] = json.loads(generated.stdout)
        for name, query in case['drafts'].items():
            (queries / name).write_text(query+'\n', encoding='utf-8')
            record('Generate draft', file='queries/'+name, executed=False)
        extensions = {'mde': 'kql', 'sentinel': 'kql', 'elastic': 'kql', 'splunk': 'spl', 'crowdstrike': 'cql'}
        for index, draft in enumerate(case.get('queries', []), 1):
            if (not isinstance(draft, dict) or not isinstance(draft.get('text'), str)
                    or not isinstance(draft.get('platform'), str) or draft['platform'] not in extensions):
                raise ValueError('Invalid workspace query')
            platform_id = draft['platform']
            name = f'draft-{index:04}-{platform_id}.{extensions[platform_id]}'
            (queries / name).write_text(draft['text'], encoding='utf-8')
            record('Preserve query draft', file='queries/'+name, executed=False)
        write_json(stage/'case.json', case)
        timeline = [dict(e, stream='production') for e in (case['production'] or {}).get('events', [])]
        timeline.extend(dict(e, stream='collection' if e.get('origin')=='collector' else 'analyst') for e in entries)
        write_json(stage/'timeline.json', sorted(timeline, key=lambda e: e['utc']))
        write_json(stage/'analysis.json', dict(sample=case['sha256'], lab=case['artifacts'],
                                              lab_reports=case.get('lab_reports', []), journal=entries, notes=case.get('notes', []),
                                              assessments=case.get('assessments', []), next_steps=case['next_steps']))
        (stage/'report.html').write_text(render(case), encoding='utf-8')
        images = stage/'screenshots'
        images.mkdir()
        snapshots(case, images)
        record('Render evidence pages', count=len(list(images.glob('*.png'))))
        capture = capture_report(stage, browser)
        record('Browser screenshot', **capture)
        record('Prepare integrity manifest')
        write_json(stage/'activity.json', audit)
        files = file_inventory(stage)
        write_json(stage/'manifest.json', dict(case_id=case['case_id'], sha256=case['sha256'],
                   captured_utc=stamp(), browser=capture, queries_executed=False, files=files))
        if target.exists() or target.is_symlink():
            raise ValueError('Bundle destination already exists')
        stage.rename(target)
        return case
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
