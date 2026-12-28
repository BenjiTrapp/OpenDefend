"""Resolve explicit OpenDefend requests without interpreting argument text."""
from src.shared.runtime import ROOT

SKILLS = ('opendefend', 'opendefend-bloodhound-quality', 'opendefend-bloodhound-review',
          'opendefend-bloodhound-drift',
          'opendefend-bloodhound-exceptions',
          'opendefend-deception-design',
          'opendefend-deception-alerts',
          'opendefend-malware-static',
          'opendefend-malware-behavior',
          'opendefend-malware-analysis',
          'opendefend-living-off-the-land',
          'opendefend-lolbas',
          'opendefend-lolbin',
          'opendefend-gtfobins',
          'opendefend-reversing-functions',
          'opendefend-reversing-lift',
          'opendefend-reversing-review',
          'opendefend-attack-mapping',
          'opendefend-detection-review',
          'opendefend-supply-chain',
          'opendefend-incident-response',
          'opendefend-finding-validation',
          'opendefend-purple-report',
          )


def expand_command(prompt, *, isolated=False):
    if not prompt:
        return prompt
    parts = prompt.strip().split(maxsplit=1)
    if not parts or parts[0] != '/opendefend':
        return prompt
    request = parts[1] if len(parts) > 1 else ''
    # Resolve only a registered name at the start of the request.
    token = request.split(maxsplit=1)[0] if request else ''
    name = token.removeprefix('$')
    selected = name if name in SKILLS[1:] else None
    if isolated:
        names = (SKILLS[0], selected) if selected else SKILLS
        instructions = '\n\n'.join(
            (ROOT / 'skills' / name / 'SKILL.md').read_text(encoding='utf-8')
            for name in names)
        context = ('Apply the relevant parts of these OpenDefend skills to the request below. '
                   'Use only supplied context. Do not run tools or take actions.\n\n' + instructions)
    else:
        context = 'Load the opendefend skill and follow its intake and routing instructions.'
        if selected:
            context += f' Load the {selected} skill for this review.'
    return context + '\n\nUser request:\n' + request
