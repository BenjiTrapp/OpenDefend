"""Correlate a sample SHA-256 with a normalized Splunk CSV, offline."""
import argparse
import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path


def digest(value):
    if not isinstance(value, str) or not re.fullmatch('[a-fA-F0-9]{64}', value):
        raise ValueError('Invalid SHA-256')
    return value.lower()


def network_report(report, sha):
    data = json.loads(report)
    if not isinstance(data, dict) or digest(data.get('sample_sha256')) != digest(sha):
        raise ValueError('TDC report belongs to a different sample')
    metadata = {key: data.get(key) for key in
                     ('id', 'mode', 'timestamp', 'incomplete', 'event_count')}
    metadata['report_sha256'] = hashlib.sha256(report).hexdigest()
    return metadata


def correlate(raw, sha, report=None):
    sha = digest(sha)
    result = dict(sha256=sha, csv_sha256=hashlib.sha256(raw).hexdigest(),
                  events=[], rows=0)
    if report is not None:
        result['tdc'] = network_report(report, sha)
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    fields = ['epoch', 'host', 'sha256', 'kind']
    if sorted(reader.fieldnames or []) != sorted(fields):
        raise ValueError('Expected epoch,host,sha256,kind')
    for row in reader:
        result['rows'] += 1
        if None in row or not all((v or '').strip() for v in row.values()):
            raise ValueError(f'Incomplete CSV row {reader.line_num}')
        stamp = datetime.fromtimestamp(float(row['epoch']), timezone.utc)
        if digest(row['sha256']) == sha:
            result['events'].append(dict(utc=stamp.isoformat(timespec='microseconds'),
                                         host=row['host'], kind=row['kind'],
                                         line=reader.line_num))
    result['events'].sort(key=lambda event: event['utc'])
    result['hosts'] = sorted({event['host'] for event in result['events']})
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sha256')
    parser.add_argument('csv', type=Path)
    parser.add_argument('--tdc', type=Path, help='TDC GET /api/network/report JSON')
    args = parser.parse_args()
    try:
        print(json.dumps(correlate(args.csv.read_bytes(), args.sha256,
                                   args.tdc.read_bytes() if args.tdc else None), indent=2))
    except (ValueError, OSError, csv.Error, OverflowError) as error:
        parser.error(str(error))
