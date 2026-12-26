"""Read-only projection of an EynaExp/REVA findings export."""
import json
from hashlib import sha256


def project(raw, *, index=False):
    data = json.loads(raw)
    session = data.get('sessionId')
    rows = data.get('findings')
    if (data.get('schemaVersion') != '1.0' or not isinstance(session, str)
            or not session.strip() or len(session) > 200
            or not isinstance(rows, list) or len(rows) > 100):
        raise ValueError('Expected REVA findings JSON v1.0')
    fields = ['id', 'status', 'evidenceId', 'severity', 'createdAt', 'cwe']
    if not index:
        fields.extend(['text', 'location'])
    items = []
    seen = set()
    for row in rows:
        item = {k: row[k] for k in fields if isinstance(row.get(k), str)}
        if (item.get('status') not in ('verified', 'hypothesis')
                or not item.get('id', '').strip() or item['id'] in seen
                or not isinstance(row.get('text'), str) or not row['text'].strip()):
            raise ValueError('Invalid or duplicate REVA finding')
        seen.add(item['id'])
        score = row.get('confidence')
        if type(score) in (float, int) and 0 <= score <= 100:
            item['confidence'] = score
        tags = row.get('techniques')
        if isinstance(tags, list):
            item['techniques'] = [t for t in tags[:20] if isinstance(t, str)]
        items.append(item)
    return json.dumps(dict(schemaVersion='1.0', sessionId=session, report_sha256=sha256(raw).hexdigest(),
                           association='manual', **{'index' if index else 'findings': items}), allow_nan=False)
