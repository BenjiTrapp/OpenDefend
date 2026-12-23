"""Resolve explicit OpenDefend requests without interpreting argument text."""
from src.shared.runtime import ROOT

SKILLS = ('opendefend', 'opendefend-bloodhound-quality', 'opendefend-bloodhound-review')


def expand_command(prompt, *, isolated=False):
    if not prompt:
        return prompt
    parts = prompt.strip().split(maxsplit=1)
    if not parts or parts[0] != '/opendefend':
        return prompt
    request = parts[1] if len(parts) > 1 else ''
    if isolated:
        instructions = '\n\n'.join(
            (ROOT / 'skills' / name / 'SKILL.md').read_text(encoding='utf-8')
            for name in SKILLS)
        context = ('Apply the relevant parts of these OpenDefend skills to the request below. '
                   'Use only supplied context. Do not run tools or take actions.\n\n' + instructions)
    else:
        context = 'Load the opendefend skill and follow its intake and routing instructions.'
    return context + '\n\nUser request:\n' + request
