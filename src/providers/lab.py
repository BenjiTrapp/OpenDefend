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
    functions = data.get('functionIndex')
    if isinstance(functions, list):
        index = []
        for item in functions[:500]:
            if not isinstance(item, dict):
                continue
            row = projection(item, ('name', 'entry', 'bytes', 'partial'))
            sites = item.get('callSites')
            row['callSites'] = [s for s in sites[:8] if isinstance(s, str) and len(s) <= 64] if isinstance(sites, list) else []
            if isinstance(sites, list) and len(row['callSites']) != len(sites):
                row['partial'] = True
            index.append(row)
        result.update(functionIndex=index, indexPartial=len(functions) > 500 or data.get('indexPartial') is True)
    return json.dumps(result, allow_nan=False)


def project_verdict(raw, sha256):
    """Retain the scoped verdict without collecting guest console or process output."""
    import hashlib

    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get('sha256') != digest(sha256):
        raise ValueError('TDC case hash mismatch')
    verdict = doc.get('verdict')
    if not isinstance(verdict, dict) or not isinstance(verdict.get('label'), str):
        raise ValueError('No verdict available')
    summary = projection(verdict, ('label', 'score'))
    reasons = verdict.get('reasons')
    if isinstance(reasons, list):
        summary['reasons'] = [r[:240] for r in reasons[:10] if isinstance(r, str)]
    memory = doc.get('memory_evidence')
    if isinstance(memory, dict):
        summary['memory'] = projection(memory, ('label', 'score', 'note'))
    return json.dumps(dict(sha256=sha256, report_sha256=hashlib.sha256(raw).hexdigest(),
                           location='TDC /api/detonation/results',
                           observation=json.dumps(summary, ensure_ascii=False, allow_nan=False, indent=2),
                           limitations='Lab verdict by requested hash. Confirm the run and original evidence. '
                                       'No production execution inferred.'))
