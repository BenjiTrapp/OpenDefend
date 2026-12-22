"""Preserve local tool exports without running or parsing their contents."""
import hashlib
import os
from pathlib import Path
import stat
import time

from src.providers.workspace import stamp
from src.providers.endpoint import timestamp


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def preserve(path, destination):
    """Stream from a regular file, rejecting links and changes during the copy."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('Only regular evidence files are accepted')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, flags), 'rb') as src:
        if fingerprint(os.fstat(src.fileno())) != fingerprint(before):
            raise ValueError('Evidence changed before capture')
        with destination.open('xb') as dest:
            for chunk in iter(lambda: src.read(1048576), b''):
                digest.update(chunk)
                dest.write(chunk)
        if (fingerprint(os.fstat(src.fileno())) != fingerprint(before)
                or fingerprint(path.lstat()) != fingerprint(before)):
            raise ValueError('Evidence changed during capture')
    return dict(file=destination.name, original_name=path.name, size=before.st_size,
                sha256=digest.hexdigest(), captured_utc=stamp(), mtime_ns=before.st_mtime_ns)


def collect(config, evidence, sha, record):
    folder = Path(config['folder'])
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('Select a dedicated local export directory')
    if evidence.resolve().is_relative_to(folder.resolve()):
        raise ValueError('Choose a bundle destination outside the export directory')
    deadline = time.monotonic() + config['seconds']
    seen, previous, inventory, entries = {}, {}, [], []
    record('Start export collection', seconds=config['seconds'], tool=config['tool'])
    while True:
        for path in sorted(folder.iterdir()):
            if path.name.startswith('.') or path.suffix.lower() in ('.tmp', '.part', '.crdownload'):
                continue
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                if path.name not in seen:
                    record('Skip non-regular or linked export', name=path.name)
                    seen[path.name] = None
                continue
            signature = fingerprint(info)
            if seen.get(path.name) == signature:
                continue
            name = f'export-{len(inventory)+1:05}.bin'
            dest = evidence/name
            try:
                item = preserve(path, dest)
            except (FileNotFoundError, ValueError):
                dest.unlink(missing_ok=True)
                record('Export changed during collection', name=path.name)
                if time.monotonic() >= deadline:
                    raise ValueError('Export still changing at end of collection')
                continue
            seen[path.name] = signature
            if previous.get(path.name) == item['sha256']:
                dest.unlink()
                continue
            previous[path.name] = item['sha256']
            inventory.append(item)
            when = item['captured_utc']
            entries.append(dict(sha256=sha, type=config['kind'], analyst=config['analyst'],
                                tool=config['tool'], version=config['version'], time=when,
                                utc=timestamp(when), action='Capture tool export',
                                location='inputs/'+name, origin='collector',
                                observation=f"{path.name} ({item['size']} bytes), SHA-256 {item['sha256']}",
                                limitations='Collection time only. File content and tool attribution unverified.'))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            time.sleep(min(1, remaining))
        except KeyboardInterrupt:
            record('Stop requested between polls')
            break
    record('Finish export collection', versions=len(entries))
    return inventory, entries


def browser_capture(report, output):
    """Capture only the escaped offline report in an isolated browser context."""
    from playwright.sync_api import sync_playwright
    with sync_playwright() as driver:
        browser = driver.chromium.launch()
        try:
            page = browser.new_page(viewport={'width': 1440, 'height': 960},
                                    offline=True, service_workers='block')
            page.goto(report.as_uri(), timeout=30000)
            page.locator('details').evaluate_all('(nodes) => nodes.forEach(n => n.open=true)')
            page.screenshot(path=str(output), full_page=True, timeout=30000)
        finally:
            browser.close()


def capture_report(stage, policy):
    if policy == 'off':
        return dict(status='disabled')
    output = stage/'screenshots/browser.png'
    try:
        browser_capture(stage/'report.html', output)
        from PIL import Image
        with Image.open(output) as image:
            if image.format != 'PNG':
                raise ValueError('Invalid screenshot format')
            image.verify()
    except Exception as error:
        output.unlink(missing_ok=True)
        if policy == 'required':
            raise ValueError('Browser capture failed. Check Playwright and Chromium availability.') from error
        return dict(status='unavailable', reason=type(error).__name__)
    return dict(status='captured', file='screenshots/browser.png')
