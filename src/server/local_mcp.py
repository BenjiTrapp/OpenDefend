"""OpenDefend's bundled read-only MCP service, stdio only."""
from pathlib import Path
import json
import os
import stat
import sys

import httpx
from mcp.server.fastmcp import FastMCP

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from skills.opendefend.scripts.scope import digest
from src.providers import ghidra, reva
from src.providers.lab import REPORT, project_network, project_static, project_verdict, projection
from src.providers.exports import rea_summary
from src.harnesses.incidents import scope

app = FastMCP('OpenDefend local evidence')


def export_bytes(sha256, name):
    root = Path(os.environ['OPENDEFEND_EXPORTS']).resolve(strict=True)
    folder = root / digest(sha256)
    path = folder / name
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or folder.resolve() != folder:
        raise ValueError('Invalid export directory')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, 'rb') as stream:
        if not os.path.samestat(before, os.fstat(fd)):
            raise ValueError('Expected regular export')
        data = stream.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError('Export exceeds 16 MiB')
        return data


def tdc(path, tool):
    with httpx.stream('GET', 'http://127.0.0.1:9000/api/' + path, timeout=15, trust_env=False,
                         headers={'X-TDC-Client': 'mcp', 'X-TDC-MCP-Tool': tool}) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > 32*1024*1024:
                raise ValueError('Report too large')
        return bytes(data)


@app.tool()
def reva_findings(sha256: str) -> str:
    """Read untrusted REVA findings. Verify the session mapping separately."""
    return reva.project(export_bytes(sha256, 'reva.json'))


@app.tool()
def reva_evidence_index(sha256: str) -> str:
    """List REVA IDs, evidence references and labels without narrative text."""
    return reva.project(export_bytes(sha256, 'reva.json'), index=True)


@app.tool()
def tdc_status() -> str:
    """Read local TDC service health."""
    return json.dumps(json.loads(tdc('status', 'tdc_status')))


@app.tool()
def tdc_verdict(sha256: str) -> str:
    """Read an existing TDC verdict for a case hash."""
    sha = digest(sha256)
    raw = tdc('detonation/results?sha256=' + sha, 'tdc_verdict')
    return project_verdict(raw, sha)


@app.tool()
def tdc_network_runs(sha256: str) -> str:
    """List matching local reports with a sample identity for explicit run selection."""
    reports = json.loads(tdc('network/reports', 'tdc_network_runs'))['reports']
    return json.dumps([projection(r, ('id', 'mode', 'timestamp')) for r in reports
                       if isinstance(r, dict) and r.get('sample_sha256') == digest(sha256)
                       and REPORT.fullmatch(str(r.get('id')))] [:100])


@app.tool()
def tdc_network_report(sha256: str, report_id: str) -> str:
    """Read one existing TDC report after verifying run and sample identity."""
    if not REPORT.fullmatch(report_id):
        raise ValueError('Expected a TDC report ID')
    raw = tdc('network/report?id=' + report_id, 'tdc_network_report')
    return project_network(raw, sha256, report_id)


@app.tool()
def ghidra_status() -> str:
    """Identify the installed Ghidra release and project configuration."""
    return json.dumps(ghidra.status())


@app.tool()
def ghidra_project_summary(sha256: str) -> str:
    """Inspect one operator-selected program in an existing Ghidra project, read-only."""
    return project_static(ghidra.project_report(), sha256)


@app.tool()
def ghidra_export(sha256: str) -> str:
    """Read and verify a local Ghidra JSON export."""
    return project_static(export_bytes(sha256, 'ghidra.json'), sha256)


@app.tool()
def endpoint_export(sha256: str, source: str) -> str:
    """Correlate a local production CSV export with the case digest."""
    if source not in ('splunk', 'mde', 'crowdstrike', 'sentinel', 'elastic'):
        raise ValueError('Unknown source')
    sha256 = digest(sha256)
    raw = export_bytes(sha256, source + '.csv')
    return json.dumps(scope(sha256, **{source: raw}))


@app.tool()
def static_summary(sha256: str, source: str) -> str:
    """Read a reviewed REA or Ghidra summary, including its provenance hash."""
    if source not in ('rea', 'ghidra'):
        raise ValueError('Unknown source')
    raw = export_bytes(sha256, source + '.json')
    return json.dumps(dict(source=source, sha256=digest(sha256), **rea_summary(raw, sha256)))


if __name__ == '__main__':
    app.run(transport='stdio')
