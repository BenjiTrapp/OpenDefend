"""Render a single case offline without a listening socket."""
import json
from html import escape
from pathlib import Path
from string import Template

from src.shared.case import Case


def render(case: Case):
    template = Template((Path(__file__).resolve().parents[2] / 'web/case.html').read_text())
    def details(obj):
        if obj is None:
            return 'No data supplied'
        return escape(json.dumps(obj, indent=2, ensure_ascii=False))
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
    drafts = ''.join(f'<h3>{escape(name)}</h3><pre>{escape(body)}</pre>'
                     for name, body in case.get('drafts', {}).items())
    return template.substitute(
        title=escape(case['case_id']), sha=case['sha256'], created=case['created_utc'],
        steps=''.join(f'<li>{escape(s)}</li>' for s in case['next_steps']),
        rows=rows, count=len(hosts) if production else '–',
        rea=details(case['artifacts'].get('rea')), tdc=details(case['artifacts'].get('tdc')),
        production=details(production), journal=''.join(journal) or '<p>No journal entries.</p>',
        drafts=drafts or '<p>No drafts generated.</p>',
        inventory=details(case.get('inventory')), notes=details(case.get('notes')),
        assessments=details(case.get('assessments')))
