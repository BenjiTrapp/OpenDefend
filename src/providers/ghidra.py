"""Read-only Ghidra integration for analyst-selected local projects."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from src.shared.runtime import ROOT, STATE


def ghidra_home():
    launcher = 'ghidraRun.bat' if os.name == 'nt' else 'ghidraRun'
    path = shutil.which(launcher)
    roots = [Path(os.environ['GHIDRA_HOME'])] if os.getenv('GHIDRA_HOME') else [
        Path('/opt/ghidra'), Path('/Applications/ghidra'), STATE / 'tools' / 'ghidra']
    if path:
        roots.append(Path(path).resolve().parent)
    for root in roots:
        for folder in [root, *sorted(root.glob('ghidra_*'), reverse=True)]:
            if (folder / launcher).is_file() and (folder / 'Ghidra/application.properties').is_file():
                return folder.resolve()
    return None


def status():
    home = ghidra_home()
    version = None
    if home:
        for line in (home / 'Ghidra/application.properties').read_text(encoding='utf-8').splitlines():
            if line.startswith('application.version='):
                version = line.partition('=')[2].strip()
    return dict(installed=bool(home), version=version,
                project=bool(os.getenv('OPENDEFEND_GHIDRA_PROJECT') and os.getenv('OPENDEFEND_GHIDRA_PROGRAM')))


def project_report():
    """Never import or launch a sample. Read one previously imported program."""
    home = ghidra_home()
    project = Path(os.environ['OPENDEFEND_GHIDRA_PROJECT']).resolve(strict=True)
    name = os.environ['OPENDEFEND_GHIDRA_PROGRAM']
    if not home or project.suffix != '.gpr' or not project.is_file() or not re.fullmatch(r'[\w][\w .+-]*', name):
        raise ValueError('Specify one local Ghidra program and project.')
    launcher = home / 'support' / ('analyzeHeadless.bat' if os.name == 'nt' else 'analyzeHeadless')
    with tempfile.TemporaryDirectory() as work:
        report = Path(work) / 'summary.json'
        subprocess.run([str(launcher), str(project.parent), project.stem, '-process', name,
                        '-readOnly', '-noanalysis', '-scriptPath', str(ROOT/'web/ghidra'),
                        '-postScript', 'OpenDefendReport.java', str(report)],
                       cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=35, check=True)
        return report.read_bytes()
