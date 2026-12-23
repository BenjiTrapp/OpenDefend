"""Render a single case offline without a listening socket."""
import json
import re
from html import escape
from pathlib import Path
from string import Template

from src.shared.case import Case


# The offline report has a script-free CSP. Mark up escaped text during export.
_TOKEN = re.compile(
    r'(?P<string>"(?:\\[^\n]|[^"\\\n])*"|\'(?:\\[^\n]|[^\'\\\n])*\')'
    r'|(?P<number>\d+(?:\.\d+)?(?:ms|[smhdw])?)'
    r'|(?P<word>[@#]?[a-zA-Z_][\w.]*)|(?P<operator>[|=~<>!:+*/%&-]+)'
)
_KEYWORDS = set('where extend summarize project by stats rex table eval select search and or not '
                'true false null condition selection contains in distinct join filter sort order'.split())


def highlight(text):
    markup = []
    end = 0
    for index, match in enumerate(_TOKEN.finditer(text)):
        if index >= 30000:
            break
        token = match.group()
        role = match.lastgroup
        following = text[match.end():match.end()+64].lstrip(' \t')
        if role in ('word', 'string') and following.startswith((':', '=')):
            role = 'key'
        elif role == 'word':
            if following.startswith('('):
                role = 'function'
            elif token.lower() in _KEYWORDS:
                role = 'keyword'
            else:
                continue
        markup.append(escape(text[end:match.start()]))
        markup.append(f'<span class="syn-{role}">{escape(token)}</span>')
        end = match.end()
    markup.append(escape(text[end:]))
    return ''.join(markup)


def render(case: Case):
    template = Template((Path(__file__).resolve().parents[2] / 'web/case.html').read_text())
    def details(obj):
        if obj is None:
            return 'No data supplied'
        return highlight(json.dumps(obj, indent=2, ensure_ascii=False))
    production = case['production']
    hosts = production['by_host'] if production else {}
    rows = ''.join(
        f'<tr><td>{escape(host)}</td><td>{state["first"]}</td>'
        f'<td>{", ".join(map(str, state["process_lines"])) or "unconfirmed"}</td></tr>'
        for host, state in hosts.items())
    journal = []
    for entry in case.get('journal', []):
        def field(name):
            return escape(str(entry.get(name, '')))
        label = 'Collected output' if entry.get('origin') == 'collector' else 'Analyst entry'
        journal.append(
            f'<article><small>{label} · {field("type")} · {field("utc")}</small>'
            f'<h3>{field("action")}</h3><p>{field("analyst")} · {field("tool")} '
            f'{field("version")} · <code>{field("location")}</code></p>'
            f'<p>{field("observation")}</p><p><strong>Limitations</strong> {field("limitations")}</p></article>')
    drafts = ''.join(f'<h3>{escape(name)}</h3><pre>{highlight(body)}</pre>'
                     for name, body in case.get('drafts', {}).items())
    saved_queries = ''.join(
        f'<h3>{escape(str(q.get("platform", "")))}</h3><p>{escape(str(q.get("question", "")))}</p>'
        f'<pre>{highlight(str(q.get("text", "")))}</pre>'
        for q in case.get('queries', []) if isinstance(q, dict))
    screenshots = []
    for index, shot in enumerate(case.get('screenshots', []), 1):
        extension = 'png' if shot['data'].startswith('data:image/png;') else 'jpeg'
        title = escape(str(shot.get('tool', 'Screenshot')))
        screenshots.append(
            f'<article><h3>{title}</h3><img src="inputs/screen-{index:04}.{extension}" alt="{title}">'
            f'<pre>{details({k:v for k,v in shot.items() if k != "data"})}</pre></article>')
    return template.substitute(
        lab_reports=details(case.get('lab_reports')), screenshots=''.join(screenshots),
        queries=saved_queries or '<p>No saved queries.</p>',
        title=escape(case['case_id']), sha=case['sha256'], created=case['created_utc'],
        steps=''.join(f'<li>{escape(s)}</li>' for s in case['next_steps']),
        rows=rows, count=len(hosts) if production else '–',
        rea=details(case['artifacts'].get('rea')), tdc=details(case['artifacts'].get('tdc')),
        production=details(production), journal=''.join(journal) or '<p>No journal entries.</p>',
        drafts=drafts or '<p>No drafts generated.</p>',
        inventory=details(case.get('inventory')), notes=details(case.get('notes')),
        assessments=details(case.get('assessments')))
