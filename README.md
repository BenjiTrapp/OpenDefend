<h1 align="center">
  <img src="docs/opendefend.webp" alt="OpenDefend" width="100%">
</h1>

<p align="center">
  <strong>A local CSIRT workspace for incident response, malware triage and forensic documentation.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#investigate-demo-42">Case walkthrough</a> ·
  <a href="#create-an-investigation-bundle">CLI example</a> ·
  <a href="docs/reference.md">Reference</a>
</p>

**A file hash matches on two hosts. Where did the file actually run?**

OpenDefend brings endpoint records, lab observations and analyst notes into one case. Follow each match back to its source, record what remains uncertain and hand the next analyst a report they can check against the original exports.

![Evidence graph mockup for DEMO-42. Splunk reports a file write on LAB-01. Defender XDR and CrowdStrike report process starts on LAB-02.](docs/mockups/evidence-graph.svg)

*The three mockups use the built-in synthetic case. The graph groups reports by host. Each line links a source to a reported match.*

## Quick start

```bash
git clone https://github.com/BenjiTrapp/OpenDefend.git
cd OpenDefend
```

**Try the demo offline.** Open `web/index.html` from the checkout in a browser. Append `#demo-graph` to the address and reload. You should see **DEMO-42** and **Demo · temporary**. This mode leaves saved cases untouched and needs no server, account or model.

**Start a local workspace.** For saved casework with optional provider and MCP support, use Python 3.10+ with `venv`. Run both commands for your platform from the repository root.

| Platform | Install | Launch without an AI client |
| --- | --- | --- |
| Windows PowerShell | `py -3 bin/opendefend init` | `py -3 bin/opendefend-start --client none` |
| macOS / Linux | `python3 bin/opendefend init` | `python3 bin/opendefend-start --client none` |

Open the [local workspace](http://127.0.0.1:8765/) or the [temporary demo](http://127.0.0.1:8765/#demo-graph) in a new tab. Use **New case** to start with just a case ID. Add a SHA-256 when you want hash searches, a Sigma draft or a matching CLI import. If you select a file, the browser calculates its hash locally without executing or uploading it.

> [!IMPORTANT]
> Keep the unauthenticated server on loopback. Browser storage is unencrypted and tied to the browser profile and origin. Use **Export backup** before changing the host, port or profile. Protect exported files like the original evidence.

## Ask OpenDefend

Open this checkout in OpenCode, an OpenChamber session backed by this OpenCode project, or Claude Code. Start a new session and try one of these requests.

```text
/opendefend Which facts would distinguish a file write from execution?
/opendefend Build a timeline from the supplied notes and flag gaps.
/opendefend Compare these two sanitized BloodHound coverage reports.
```

In Codex, mention `$opendefend` directly or pass the slash command through the launcher. The same launcher syntax works with `--client claude` and `--client opencode`.

```bash
bin/opendefend-start --client codex --run '/opendefend What should a handoff contain?'
```

In Case chat, choose a model provider and prefix your question with `/opendefend`. After approval the server includes the three built-in skill instructions with the reviewed text. Offline chat supports its usual case questions with the same prefix. See [client setup](docs/reference.md#skills-and-tests) for global installation.

## Investigate DEMO-42

### 1. Check what each sensor saw

In **Investigations**, compare the three rows in the UTC timeline. Splunk recorded a file write on `LAB-01`. That leaves execution on that host unconfirmed. On `LAB-02`, the Defender XDR and CrowdStrike process start reports are one second apart. Check the original process identifiers before counting two executions.

![Timeline mockup with a file write at 00:00:00 UTC and two process start reports at 00:00:30 and 00:00:31. The Defender row is cited.](docs/mockups/timeline.svg)

Select **Cite** beside `mde:3`, then open **Findings**. The entry carries the timestamp, host, event and source line. Keep your interpretation in a separate note.

### 2. Ask a narrower question

Open **Case chat** and enter `Process starts host:LAB-02`. The default local rules return the two matching records. Ask `Next steps` to see the follow-up for each host.

![Case chat mockup showing two source references for LAB-02 and separate next steps for each host.](docs/mockups/case-chat.svg)

### 3. Prepare the handoff

In **Evidence**, use **Save PNG** to capture the current evidence view. Choose **Export case** for the case JSON. If you need a bundle, pass that JSON to the CLI with `--workspace` and supply the matching original exports again. [How to preserve a browser case](docs/reference.md#evidence-capture-and-documentation)

## Create an investigation bundle

This Bash example uses a separate fixture, **INC-1**, with one process start on `pc1` and two journal entries. Run it after installation with Node.js 18+ available. The example skips the optional browser capture and still produces a PNG evidence sheet.

```bash
hash=$(printf 'a%.0s' {1..64})
run=$(mktemp -d)
python3 bin/opendefend INC-1 "$hash" --bundle "$run/case" \
  --splunk tests/fixtures/events.csv \
  --journal tests/fixtures/journal.jsonl \
  --no-browser > "$run/result.json"

python3 bin/opendefend verify "$run/case"
echo "$run/case/report.html"
```

Open the printed report path. Under **Production**, look for `pc1` and CSV line `2`. Import `case.json` to continue the investigation in the workspace.

The CLI prints a manifest SHA-256 to stderr. Keep it separately and use [verification with a trusted digest](docs/reference.md#verify-before-handoff) at handoff. A local check alone compares files with the unsigned manifest beside them.

[Example bundle](docs/example-bundle.zip) · [Evidence sheet](docs/evidence.png) · [HTML report source](docs/example.html)

## Reference

| Task | Where to start |
| --- | --- |
| Import endpoint telemetry | [CSV schemas for Splunk, Defender XDR, Sentinel, CrowdStrike and Elastic](docs/reference.md#edr-and-siem-exports) |
| Save one case or all cases to a local vault | [Obsidian snapshots](docs/reference.md#obsidian-snapshots) |
| Review additional forensic integrations | [MCP candidates](docs/reference.md#additional-mcp-candidates) |
| Map PE / ELF addresses and review Ghidra call sites | [Reversing](docs/reference.md#reversing) |
| Build a workflow and export a Jupyter notebook | [Workflow canvas](docs/reference.md#workflow-canvas) · [Synthetic notebook](docs/workflow-demo.ipynb) |
| Design a query from a question | [Query designer](docs/reference.md#query-designer) |
| Attach tool screenshots and review TDC results | [Lab controls](docs/reference.md#tdc-controls-and-screenshots) |
| Compare endpoint and lab evidence | [Malware Lab, TDC, Ghidra and REA](docs/reference.md#malware-lab) |
| Draft a hunt or Sigma rule | [Workspace views and draft validation](docs/reference.md#workspace-views) |
| Configure a model or read-only tools | [Providers and MCP](docs/reference.md#providers-and-mcp) · [AI clients](docs/reference.md#start-the-workspace-and-connect-models) |
| Collect reports and screenshots | [Automatic collection](docs/reference.md#automatically-collect-tool-exports) · [Bundle contents](docs/reference.md#create-an-investigation-bundle) |
| Review controls and coverage | [MITRE, BloodHound and deception](docs/reference.md#optional-integrations) |
| Work on OpenDefend | [Skills, tests and credits](docs/reference.md#skills-and-tests) |

Searches and detection rules are drafts. Review field mappings and time windows before running them. Case chat uses local rules by default. If you enable a model, review and redact each request before you approve it.
