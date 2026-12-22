"""Compare two aggregate, analyst-approved control snapshots."""
import json
import sys
from pathlib import Path


def compare(pair):
    if not isinstance(pair, list) or len(pair) != 2:
        raise ValueError('Exactly two snapshots required')
    for item in pair:
        if not isinstance(item, dict) or not all(
            isinstance(item.get(k), str) and item[k].strip() for k in ('scope', 'policy')
        ):
            raise ValueError('Scope and policy required')
        if not all(type(item.get(k)) is int for k in ('expected', 'covered', 'exceptions')):
            raise ValueError('Integer counts required')
        if not 0 <= item['exceptions'] <= item['covered'] <= item['expected']:
            raise ValueError('Inconsistent inventory counts')
    before, after = pair
    if any(before[k] != after[k] for k in ('scope', 'policy', 'expected')):
        return {'delta': None, 'reason': 'Baseline changed'}
    if not before['expected'] or any(x['covered'] != x['expected'] for x in pair):
        return {'delta': None, 'reason': 'Coverage incomplete or unknown'}
    return {'delta': after['exceptions'] - before['exceptions'],
            'remaining': after['exceptions'], 'review': 'Manual review required'}


if __name__ == '__main__':
    try:
        if len(sys.argv) != 2:
            raise ValueError('compare.py comparison.json')
        print(json.dumps(compare(json.loads(Path(sys.argv[1]).read_text())), ensure_ascii=False))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
