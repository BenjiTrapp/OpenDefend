from src.providers.exports import rea_summary
from skills.opendefend.scripts.scope import network_report


def analyze(sha, tdc, rea):
    findings = {}
    if rea is not None:
        findings['rea'] = rea_summary(rea, sha)
    if tdc is not None:
        findings['tdc'] = network_report(tdc, sha)
    return findings
