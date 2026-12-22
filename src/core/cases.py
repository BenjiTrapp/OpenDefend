from datetime import datetime, timezone

from skills.opendefend.scripts.scope import digest
from src.harnesses.artifacts import analyze
from src.harnesses.incidents import scope
from src.shared.case import Case


def investigate(case_id, sha, splunk=None, tdc=None, rea=None, allow_empty=False, **exports) -> Case:
    sha = digest(sha)
    if not case_id.strip() or not (allow_empty or exports or any(x is not None for x in (splunk, tdc, rea))):
        raise ValueError('Provide a case ID and at least one export')
    artifacts = analyze(sha, tdc, rea)
    production = scope(sha, splunk, **exports) if splunk is not None or exports else None
    steps = []
    if production is None:
        steps.append('No production data. Prepare an EDR or SIEM search.')
    elif not production['events']:
        steps.append('No hash matches. Check the time window and sensor coverage.')
    else:
        for host, state in production['by_host'].items():
            question = ('Review the process tree and subsequent activity' if state['process_lines']
                        else 'Check process events for execution')
            steps.append(f'{host} · {question}')
    if production:
        for name, info in production['sources'].items():
            if info['missing_hash']:
                steps.append(f"{name} · {info['missing_hash']} rows excluded due to missing SHA-256.")
    if 'tdc' in artifacts:
        steps.append('Check TDC run identity and coverage. Exclude simulated destinations.')
    if 'rea' in artifacts:
        steps.append('Compare static observations with runtime evidence.')
    return Case(case_id=case_id, sha256=sha, created_utc=datetime.now(timezone.utc).isoformat(),
                artifacts=artifacts, production=production, next_steps=steps)
