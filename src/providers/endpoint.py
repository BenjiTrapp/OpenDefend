"""Read projected, flat event exports. Preserve the source line for each hit."""
import csv
import hashlib
import io
import re
from datetime import datetime, timezone

from skills.opendefend.scripts.scope import digest

# timestamp, device, file hash, action, process-start marker
FIELDS = {
    'mde': ('Timestamp', 'DeviceName', 'SHA256', 'ActionType', 'ProcessCreated'),
    'sentinel': ('TimeGenerated', 'DeviceName', 'SHA256', 'ActionType', 'ProcessCreated'),
    'crowdstrike': ('@timestamp', 'ComputerName', 'SHA256HashData', '#event_simpleName', 'ProcessRollup2'),
    'elastic': ('@timestamp', 'host.name', 'process.hash.sha256', 'event.type', 'start'),
}


def timestamp(value):
    if re.fullmatch(r'\d{13}', value):
        stamp = datetime.fromtimestamp(int(value) / 1000, timezone.utc)
    else:
        stamp = datetime.fromisoformat(value.removesuffix('Z') + ('+00:00' if value.endswith('Z') else ''))
        if stamp.tzinfo is None:
            raise ValueError('UTC or an explicit offset is required')
    return stamp.astimezone(timezone.utc).isoformat(timespec='microseconds')


def endpoint(provider, raw, sha):
    clock, host, fingerprint, action, marker = FIELDS[provider]
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    names = reader.fieldnames or []
    if provider == 'crowdstrike' and action not in names:
        action = 'event_simpleName'
    required = {clock, host, fingerprint, action}
    if provider == 'elastic':
        required.add('event.category')
    if not required.issubset(names) or len(names) != len(set(names)):
        raise ValueError(f'{provider} requires unique columns {sorted(required)}')
    result = dict(csv_sha256=hashlib.sha256(raw).hexdigest(), rows=0, events=[], missing_hash=0)
    for row in reader:
        result['rows'] += 1
        if None in row or None in row.values():
            raise ValueError(f'{provider} row {reader.line_num} is incomplete')
        if not row[fingerprint].strip():
            result['missing_hash'] += 1
            continue
        if digest(row[fingerprint].strip()) != sha:
            continue
        if not row[host].strip() or not row[action].strip():
            raise ValueError(f'{provider} row {reader.line_num} is missing the host or action')
        start = row[action] == marker and (provider != 'elastic' or row['event.category'] == 'process')
        result['events'].append(dict(utc=timestamp(row[clock].strip()), host=row[host].strip(),
                                     line=reader.line_num, action=row[action],
                                     kind='process_start' if start else 'observation'))
    return result
