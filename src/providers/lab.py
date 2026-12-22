"""Small projections of local lab reports. Exclude payloads, headers and content."""
import json
import re
from skills.opendefend.scripts.scope import digest, network_report
from src.providers.exports import rea_summary

REPORT = re.compile(r'[a-f0-9]{32}')
FIELDS = ('type', 'ts', 'pid', 'process', 'dest', 'port', 'in_tree', 'interval', 'connections',
          'periodic', 'jitter', 'origin', 'first_ts', 'last_ts', 'synthetic', 'src', 'proto')


def projection(record, fields):
    return {key: item for key in fields if (item := record.get(key)) is not None
            and (isinstance(item, (bool, int, float)) or isinstance(item, str) and len(item) <= 260)}


def project_network(raw, sha256, report_id):
    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get('id') != report_id:
        raise ValueError('Different report ID')
    metadata = network_report(raw, sha256)
    events = doc.get('events', [])
    if not isinstance(events, list) or not all(isinstance(item, dict) for item in events):
        raise ValueError('Invalid event list')
    output = projection(metadata, metadata.keys())
    output.update(sample_sha256=digest(sha256), events=[projection(e, FIELDS) for e in events[:10000]],
                  event_count=len(events), truncated=len(events)>10000)
    return json.dumps(output, allow_nan=False)


def project_static(raw, sha256):
    result = rea_summary(raw, sha256)
    data = json.loads(raw)
    result.update(projection(data, ('format', 'language', 'functions')), sha256=digest(sha256))
    if isinstance(data.get('imports'), list):
        result['imports'] = [s for s in data['imports'][:500] if isinstance(s, str) and len(s)<=160]
    return json.dumps(result)
