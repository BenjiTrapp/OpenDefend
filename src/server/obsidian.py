"""Write local, self-contained Obsidian snapshots. No vault plugins or external calls."""
from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from uuid import uuid4
from zipfile import ZipFile, ZIP_DEFLATED

from src.harnesses.bundle import preserve_screenshots
from src.harnesses.integrity import inventory


def encoded(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)


def block(value, language='json'):
    # No imported Markdown, embeds or language tags can escape the literal block.
    text = encoded(value) if language == 'json' else str(value)
    text = text.replace('\r\n', '\n').replace('\r', '\n').replace('\x00', '\\0')
    fence = '`' * max(3, 1 + max((len(s) for s in re.findall(r'`+', text)), default=0))
    return f'{fence}{language}\n{text}\n{fence}\n\n'


def write_case(folder, case, number):
    folder.mkdir()
    assets = folder / 'attachments'
    assets.mkdir()
    (folder / 'case.json').write_text(encoded(case), encoding='utf-8')
    title = f'Case {number:03}'
    identity = {k: case[k] for k in ('case_id', 'sha256', 'created_utc', 'status', 'priority') if k in case}
    note = [f'# {title}\n\n[All cases](../Index.md) · [Case JSON](case.json)\n\n', block(identity)]

    def section(name, body):
        if not body:
            return
        filename = name.replace(' ', '-') + '.md'
        note.append(f'- [{name}]({filename})\n')
        (folder / filename).write_text(f'# {name}\n\n[{title}](Case.md)\n\n' + body, encoding='utf-8')

    for name, field in [('Evidence inventory', 'inventory'), ('Production timeline', 'production'),
                        ('Lab sources', 'artifacts'), ('Lab reports', 'lab_reports'),
                        ('Assessments', 'assessments'), ('Workflows', 'workflows'),
                        ('Next steps', 'next_steps'), ('Tasks', 'tasks')]:
        if case.get(field):
            section(name, block(case[field]))
    for name, field in [('Findings', 'notes'), ('Analysis journal', 'journal')]:
        entries = case.get(field, [])
        section(name, ''.join(f'## Entry {i}\n\n' + block(entry)
                              for i, entry in enumerate(entries, 1)))
    images = []
    attachments = preserve_screenshots(case, assets) if case.get('screenshots') else []
    for i, meta in enumerate(attachments, 1):
        images.append(f"## Screenshot {i}\n\n![Evidence](attachments/{meta['file']})\n\n" +
                      block({k: v for k, v in case['screenshots'][i-1].items() if k != 'data'}))
    section('Screenshots', ''.join(images))
    drafts = []
    languages = {'splunk': 'spl', 'mde': 'kql', 'sentinel': 'kql', 'elastic': 'kql', 'crowdstrike': 'cql'}
    for i, query in enumerate(case.get('queries', []), 1):
        drafts.append(f'## Saved query {i} · not executed\n\n' +
                      block({k: v for k, v in query.items() if k != 'text'}) +
                      block(query['text'], languages.get(query['platform'], 'text')))
    for i, (name, text) in enumerate(case.get('drafts', {}).items(), 1):
        language = name.rsplit('.', 1)[-1]
        drafts.append(f'## Generated draft {i} · not executed\n\n' + block(name, 'text') +
                      block(text, language if language in ('spl', 'kql', 'cql', 'yml', 'yaml') else 'text'))
    section('Queries and rules', ''.join(drafts))
    (folder / 'Case.md').write_text(''.join(note), encoding='utf-8')


def export(cases, vault=None):
    """Return a fresh directory name and, for downloads, a ZIP payload."""
    if not isinstance(cases, list) or not 1 <= len(cases) <= 500:
        raise ValueError('Invalid case count')
    now = datetime.now(timezone.utc)
    name = f'OpenDefend-{now:%Y%m%dT%H%M%SZ}-{uuid4().hex[:10]}'
    with TemporaryDirectory(prefix='.od-stage-', dir=vault) as temp:
        root = Path(temp) / name
        root.mkdir(mode=0o700)
        index = ['# OpenDefend\n\n', f'Exported {now.isoformat()} · {len(cases)} cases\n\n',
                 '[Restore data](workspace.json) · [File hashes](manifest.json)\n\n',
                 'Stored case data only. Preserve original samples, logs and reports separately.\n\n']
        for number, case in enumerate(cases, 1):
            if not isinstance(case, dict) or not isinstance(case.get('case_id'), str) or not case['case_id'].strip():
                raise ValueError('Invalid case')
            folder = f'Case-{number:03}'
            index.append(f'## [Case {number:03}]({folder}/Case.md)\n\n' + block(case['case_id'], 'text'))
            write_case(root / folder, case, number)
        (root / 'Index.md').write_text(''.join(index), encoding='utf-8')
        (root / 'workspace.json').write_text(encoded(cases), encoding='utf-8')
        manifest = dict(exported_utc=now.isoformat(), files=inventory(root))
        (root / 'manifest.json').write_text(encoded(manifest), encoding='utf-8')
        if vault is not None:
            root.rename(Path(vault) / name)
            return name, None
        payload = BytesIO()
        with ZipFile(payload, 'w', compression=ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob('*')):
                if path.is_file():
                    archive.write(path, path.relative_to(temp))
        return name, payload.getvalue()
