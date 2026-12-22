"""Offline workspace bridges. Credentials stay in the CLI process."""
from datetime import datetime, timezone
import hashlib
import json
import re
from urllib.parse import urlsplit, urlencode
from urllib.request import build_opener, HTTPRedirectHandler, Request

SOURCES = {
    name: f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{name}-attack/{name}-attack.json'
    for name in ('enterprise', 'mobile', 'ics')
}
SOURCES.update(atlas='https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml',
               d3fend='https://d3fend.mitre.org/ontologies/d3fend.json',
               mappings='https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.json')


def stamp():
    return datetime.now(timezone.utc).isoformat()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def fetch(url, token=None):
    headers = {'Authorization': 'Bearer ' + token} if token else {}
    request = Request(url, headers=headers)
    limit = (16 if token else 192) * 1024**2
    with build_opener(NoRedirect()).open(request, timeout=60) as response:
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Response too large')
    return raw


def quality(origin, environment, token):
    parsed = urlsplit(origin)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.path not in ('', '/') or parsed.query or parsed.fragment
            or not token or not token.strip() or not environment.strip()):
        raise ValueError('HTTPS origin, environment and BLOODHOUND_TOKEN required')
    query = urlencode(dict(environment_id=environment, limit=30))
    raw = fetch(origin.rstrip('/') + '/api/v2/data-quality-stats?' + query, token)
    result = json.loads(raw)
    if not isinstance(result, dict) or not isinstance(result.get('data'), (list, dict)):
        raise ValueError('Unexpected statistics response')
    return dict(kind='bloodhound-quality', created=stamp(), environment=environment,
                data=result['data'], sha256=hashlib.sha256(raw).hexdigest())


def values(obj):
    if isinstance(obj, dict):
        yield obj
        for item in obj.values():
            yield from values(item)
    elif isinstance(obj, list):
        for item in obj:
            yield from values(item)


def literal(node, field):
    for key, val in node.items():
        if re.split('[:/#]', key)[-1] == field:
            if isinstance(val, list):
                val = val[0] if val else ''
            if isinstance(val, dict):
                val = val.get('@value', '')
            return str(val)
    return ''


def parse(name, raw):
    if name == 'atlas':
        import yaml
        doc = yaml.safe_load(raw)
        for obj in values(doc):
            if re.fullmatch(r'AML\.T\d+(?:\.\d+)?', str(obj.get('id'))) and obj.get('name'):
                yield obj['id'], obj['name'], obj.get('description', '')
    elif name == 'd3fend':
        for obj in json.loads(raw)['@graph']:
            code = literal(obj, 'd3fend-id').strip()
            if code.startswith('D3-'):
                yield code, literal(obj, 'label') or code, literal(obj, 'definition')
    else:
        for obj in json.loads(raw)['objects']:
            if obj['type'] != 'attack-pattern' or obj.get('revoked') or obj.get('x_mitre_deprecated'):
                continue
            for ref in obj.get('external_references', []):
                code = ref.get('external_id', '')
                if re.fullmatch(r'T\d{4}(?:\.\d{3})?', code):
                    yield code, obj['name'], obj.get('description', '')
                    break


def sync(folder=None):
    rows, hashes = {}, {}
    for name, url in SOURCES.items():
        raw = fetch(url) if folder is None else (folder / url.split('/')[-1]).read_bytes()
        hashes[name] = hashlib.sha256(raw).hexdigest()
        if name == 'mappings':
            mappings = json.loads(raw)['results']['bindings']
            if not mappings:
                raise ValueError('Empty D3FEND mappings')
            break
        found = False
        for code, title, description in parse(name, raw):
            found = True
            rows[name, code] = dict(domain=name, id=code, title=title, description=description)
        if not found:
            raise ValueError('No techniques in ' + name)
    return dict(kind='mitre', created=stamp(), hashes=hashes, rows=list(rows.values()),
                mappings=mappings)
