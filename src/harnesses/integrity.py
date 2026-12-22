"""Compare a case tree with its manifest without following symbolic links."""
import hashlib
import json
import stat

from skills.opendefend.scripts.scope import digest


def file_hash(path):
    value = hashlib.sha256()
    with path.open('rb') as handle:
        for part in iter(lambda: handle.read(1048576), b''):
            value.update(part)
    return value.hexdigest()


def inventory(root):
    files = {}
    for path in sorted(root.rglob('*')):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise ValueError('Unexpected link or special file in bundle')
        name = path.relative_to(root).as_posix()
        if name != 'manifest.json':
            files[name] = file_hash(path)
    return files


def verify(root, expected=None):
    manifest = root/'manifest.json'
    if root.is_symlink() or manifest.is_symlink() or not manifest.is_file():
        raise ValueError('Expected a local bundle and regular manifest.json')
    raw = manifest.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if expected and actual != digest(expected):
        raise ValueError('Manifest does not match the trusted digest')
    data = json.loads(raw)
    files = data.get('files') if isinstance(data, dict) else None
    if not isinstance(files, dict) or not {'case.json','report.html','activity.json'} <= files.keys():
        raise ValueError('Invalid manifest')
    observed = inventory(root)
    missing = sorted(files.keys() - observed.keys())
    extra = sorted(observed.keys() - files.keys())
    changed = sorted(k for k in files.keys() & observed.keys() if files[k] != observed[k])
    return dict(ok=not (missing or extra or changed), manifest_sha256=actual,
                pinned=bool(expected), files=len(files), missing=missing, extra=extra, changed=changed)
