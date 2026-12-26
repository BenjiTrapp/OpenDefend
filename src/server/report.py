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
    r'|(?P<number>\b(?:0x[\da-f]+|0b[01]+|\d+(?:\.\d+)?(?:e[+-]?\d+|ms|[smhdw])?)\b)'
    r'|(?P<word>[$@#]?[a-z_][\w.]*)|(?P<operator>[|=~<>!:+*/%&^-]+|[{}()\[\],;])', re.I)
_KEYWORDS = set('where extend summarize project by stats rex table eval select search and or not '
                'true false null condition selection contains in distinct join filter sort order '
                'from group let as take limit union parse bin count rule meta strings any all '
                'if else for while return def class function const var import void static int char'.split())
_ASM = set('mov movzx movsx lea push pop add sub inc dec and or xor cmp test call ret '
           'jmp je jne jz jnz ja jb jg jl nop byte word dword qword ptr'.split())


def highlight(text, language=''):
    lang = language.lower()
    if lang in ('text', 'txt', 'plaintext'):
        return escape(text)
    # Choose comment delimiters from constants, never from imported language labels.
    assembly = lang in ('asm', 'assembly', 'x64', 'x86', 'x86_64', 'nasm', 'disasm')
    if assembly:
        comment = r';[^\n]*'
    elif lang in ('yaml', 'yml', 'sigma', 'py', 'python', 'sh', 'bash', 'powershell', 'ps1'):
        comment = r'#[^\n]*'
    elif lang == 'sql':
        comment = r'--[^\n]*'
    elif lang in ('json', 'jsonl', 'ndjson'):
        comment = ''
    else:
        comment = r'//[^\n]*|/\*[\s\S]*?(?:\*/|$)'
    pattern = re.compile(f'(?P<comment>{comment})|{_TOKEN.pattern}', re.I) if comment else _TOKEN
    markup = []
    end = 0
    for index, match in enumerate(pattern.finditer(text)):
        if index >= 30000:
            break
        token = match.group()
        role = match.lastgroup
        following = text[match.end():match.end()+64].lstrip(' \t')
        if role == 'word' and token.startswith(('#', '@', '$')):
            role = 'field'
        elif role in ('word', 'string') and following.startswith((':', '=')):
            role = 'key'
        elif role == 'word':
            if following.startswith('(') or token.startswith('FUN_'):
                role = 'function'
            elif token.lower() in _KEYWORDS or (assembly and token.lower() in _ASM):
                role = 'keyword'
            elif assembly and re.fullmatch(r'[re]?(?:[abcd]x|[sd]i|[bs]p|ip)|r\d+[bwd]?', token, re.I):
                role = 'field'
            elif token[0].isupper() or '.' in token:
                role = 'field'
            else:
                continue
        markup.append(escape(text[end:match.start()]))
        markup.append(f'<span class="syn-{role}">{escape(token)}</span>')
        end = match.end()
    markup.append(escape(text[end:]))
    return ''.join(markup)


def prose(text):
    """Keep Markdown delimiters in the offline transcript for copying."""
    parts = []
    fence = language = ''
    pos = 0

    def inline(chunk):
        end = 0
        result = []
        for m in re.finditer(r'`[^`\r\n]+`|\b(?:0x[\da-f]+|FUN_[\da-f]+)\b', chunk, re.I):
            result.append(escape(chunk[end:m.start()]))
            result.append('<code>' + highlight(m[0]) + '</code>')
            end = m.end()
        result.append(escape(chunk[end:]))
        return ''.join(result)

    for match in re.finditer(r'^ {0,3}(`{3,}|~{3,})([^\r\n]*)(?:\r?\n|$)', text, re.M):
        if fence and (not match[1].startswith(fence) or match[2].strip()):
            continue
        chunk = text[pos:match.start()]
        if fence:
            parts.append('<code>' + highlight(chunk, language) + '</code>')
            fence = ''
        else:
            parts.append(inline(chunk))
            fence = match[1]
            language = (match[2].split() or [''])[0]
        parts.append(escape(match[0]))
        pos = match.end()
    parts.append(highlight(text[pos:], language) if fence else inline(text[pos:]))
    return ''.join(parts)


def render(case: Case):
    template = Template((Path(__file__).resolve().parents[2] / 'web/case.html').read_text())
    def details(obj):
        if obj is None:
            return 'No data supplied'
        return highlight(json.dumps(obj, indent=2, ensure_ascii=False), 'json')
    production = case['production']
    hosts = production['by_host'] if production else {}
    rows = ''.join(
        f'<tr><td>{escape(host)}</td><td>{state["first"]}</td>'
        f'<td>{", ".join(map(str, state["process_lines"])) or "unconfirmed"}</td></tr>'
        for host, state in hosts.items())
    journal = []
    for entry in case.get('journal', []):
        def field(name):
            value = str(entry.get(name, ''))
            return prose(value) if name in ('location', 'observation', 'action') else escape(value)
        label = 'Collected output' if entry.get('origin') == 'collector' else 'Analyst entry'
        journal.append(
            f'<article><small>{label} · {field("type")} · {field("utc")}</small>'
            f'<h3>{field("action")}</h3><p>{field("analyst")} · {field("tool")} '
            f'{field("version")} · <code>{field("location")}</code></p>'
            f'<p>{field("observation")}</p><p><strong>Limitations</strong> {field("limitations")}</p></article>')
    drafts = ''.join(f'<h3>{escape(name)}</h3><pre>{highlight(body, name.rsplit(".", 1)[-1])}</pre>'
                     for name, body in case.get('drafts', {}).items())
    saved_queries = ''.join(
        f'<h3>{escape(str(q.get("platform", "")))}</h3><p>{escape(str(q.get("question", "")))}</p>'
        f'<pre>{highlight(str(q.get("text", "")), str(q.get("platform", "")))}</pre>'
        for q in case.get('queries', []) if isinstance(q, dict))
    notes = []
    for note in case.get('notes') or []:
        if isinstance(note, dict) and isinstance(note.get('text'), str):
            meta = {k: v for k, v in note.items() if k != 'text'}
            notes.append(f'<article><pre>{details(meta)}</pre><p>{prose(note["text"])}</p></article>')
        else:
            notes.append(f'<pre>{details(note)}</pre>')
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
        inventory=details(case.get('inventory')), notes=''.join(notes) or '<p>No findings.</p>',
        assessments=details(case.get('assessments')))
