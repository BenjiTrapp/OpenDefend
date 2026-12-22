"""Read an analyst-reviewed summary, independent of the REA version."""
import hashlib
import json

from skills.opendefend.scripts.scope import digest


def rea_summary(raw, sha):
    data = json.loads(raw)
    if not isinstance(data, dict) or digest(data.get('sha256')) != digest(sha):
        raise ValueError('Check REA sample identity')
    fields = ('location', 'observation', 'limitations')
    if not all(isinstance(data.get(k), str) and data[k].strip() for k in fields):
        raise ValueError('REA requires location, observation and limitations')
    return dict(report_sha256=hashlib.sha256(raw).hexdigest(),
                **{k: data[k] for k in fields})
