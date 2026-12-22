from src.providers.endpoint import endpoint
from skills.opendefend.scripts.scope import correlate


def scope(sha, raw=None, **exports):
    result = dict(sha256=sha, rows=0, sources={}, events=[])
    if raw is not None:
        exports['splunk'] = raw
    for name, data in exports.items():
        part = correlate(data, sha) if name == 'splunk' else endpoint(name, data, sha)
        if name == 'splunk':
            result['csv_sha256'] = part['csv_sha256']
        result['sources'][name] = dict(rows=part['rows'], csv_sha256=part['csv_sha256'],
                                       missing_hash=part.get('missing_hash', 0), hits=len(part['events']))
        result['rows'] += part['rows']
        result['events'].extend(dict(e, source=name) for e in part['events'])
    result['events'].sort(key=lambda event: event['utc'])
    by_host = {}
    for event in result['events']:
        host = event['host']
        state = by_host.setdefault(host, dict(first=event['utc'], process_lines=[]))
        state['last'] = event['utc']
        if event['kind'] == 'process_start':
            state['process_lines'].append(event['line'] if len(exports)==1 else f"{event['source']}:{event['line']}")
    result['hosts'] = sorted(by_host)
    result['by_host'] = by_host
    return result
