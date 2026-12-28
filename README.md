<h1 align="center">
  <img src="docs/opendefend.webp" alt="OpenDefend" width="100%">
</h1>

<p align="center">
  <strong>A local CSIRT workspace for incident response, malware triage and forensic documentation.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#nightshift-static-crackme-investigation">Nightshift case</a> ·
  <a href="#investigate-demo-42">Synthetic demo</a> ·
  <a href="#create-an-investigation-bundle">CLI example</a> ·
  <a href="docs/reference.md">Reference</a>
</p>

**Where does a Windows crackme check its input?**

OpenDefend connects a file's structure, function references and analyst notes in one case. Follow the [Nightshift investigation](#nightshift-static-crackme-investigation) or [import the saved case](docs/nightshift/case.json) using **Import JSON**.

![OpenDefend Reversing view for LAB-NIGHTSHIFT-01 showing the verified SHA-256, x86-64 PE layout and entry point.](docs/nightshift/map.png)

## Nightshift static crackme investigation

**LAB-NIGHTSHIFT-01** uses an original 2,560-byte Windows x64 puzzle. The screenshots are Firefox captures of TDC and OpenDefend working with the compiled file. The exercise used static analysis only. No sample execution, VM events or production telemetry were collected.

### 1. Check the PE in TDC

The [Transportable Detonation Chamber](https://github.com/BenjiTrapp/transportable-detonation-chamber/tree/98ad580f87ac77137d9d257615339fb0838d5c58) PE viewer reports three sections. Only `.text` is executable. The import table lists four Kernel32 functions for console I/O and process exit.

![TDC Hex Editor displaying the structure and entropy of nightshift.exe in PE Header Analysis.](docs/nightshift/tdc.png)

The **Clean** label describes this static check. It cannot establish runtime safety. TDC also attributes the linker to Visual C++. The [build script](docs/nightshift/build.sh) used Clang and LLD 23.1.7. This discrepancy is a useful reason to check tool labels against primary evidence.

[PE report](docs/nightshift/tdc-pe.json) · [Import graph](docs/nightshift/tdc-imports.json)

### 2. Follow the call in Ghidra

Ghidra 12.2 identifies a call at `0x1400010CE` from the entry function to `0x140001170`. OpenDefend maps that target to file offset `0x570`. The disassembly checks for six input bytes at `0x140001181` and compares individual bytes at `0x1400011C1`. A mismatch returns zero. The [source](docs/nightshift/nightshift.c) contains the solution.

![OpenDefend address lookup and Ghidra function index linking the entry function to the input check.](docs/nightshift/functions.png)

[Function index](docs/nightshift/ghidra.json) · [Case with journal and TDC screenshot](docs/nightshift/case.json)

### Compare the static control flow

In **Reversing**, select the verified PE copy and enter the preferred function VA in **Static PE lift**. Choose **Lift & compare** to see which branches can be resolved and where analysis stops. Export both views or prepare a journal entry. The [static lifting guide](docs/static-lift.md) covers the offline CLI and optional LLVM comparisons from [Karyo](https://github.com/eversinc33/Karyo).

### 3. Check permissions in the workflow canvas

The **Static file review** workflow counts the PE headers as a separate region. That explains why the chart shows four regions for a three-section executable.

![A completed OpenDefend workflow for Nightshift showing three read-only regions and one executable region.](docs/nightshift/flow.png)

### 4. Review the evidence with AI Analyst

Open **Casework → AI Analyst**, select the Ghidra report and expand **Inspect source**. Enter a redacted excerpt and a question, then choose **Prepare review**. Check the editable `/opendefend` draft before sending it to the configured provider. In local mode you can copy the draft. Save follow-up questions as investigation tasks and model replies as hypotheses.

![Nightshift in AI Analyst with the Ghidra source selected and an unsent local review draft.](docs/nightshift/analyst.png)

### Bring in a REVA session

The review workflow draws on [EynaExp/REVA](https://github.com/EynaExp/reva). Import a [findings JSON export](https://github.com/EynaExp/reva/blob/main/server/findingsReport.js) in **REVA · session review**. For repeat access, place the export at `$OPENDEFEND_EXPORTS/<sample-sha256>/reva.json` before starting OpenDefend and enable **REVA** in **MCP tools**.

- `reva_evidence_index` lists IDs, references and source labels without finding text.
- `reva_findings` reads the findings and hashes the original report. Both tools omit reproduction instructions.

Verify the session against your sample before linking selected findings. The v1.0 report has no sample digest. The directory is a manual mapping. OpenDefend keeps the source status and report digest, and records each imported claim as a hypothesis. The adapter reads local files only. It does not start REVA, execute samples or control a debugger.

<details>
<summary>Rebuild the exercise without running it</summary>

Use a POSIX shell with Clang, LLD, llvm-dlltool and sha256sum. The script creates a new output directory. Compiler versions can affect the digest.

```bash
sh docs/nightshift/build.sh nightshift-build
```

The recorded SHA-256 is `04bfcc1d1454d52ef5f021f557890e8b030bf93745a27dfee26f70aa8825b25d`. In **Reversing** select the matching copy and click **Verify & map**. If the hash differs, create a separate case for that build.

</details>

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

In **AI Analyst → Analyst arsenal**, choose automatic routing or one of twenty-one specialists. [Try six defensive reviews](docs/defensive-reviews.md) covering ATT&CK, telemetry, release provenance, incident response, finding validation and purple-team reports. [See the skill directory](docs/reference.md#skills-and-tests). To request a specific review in a client, use a command like the following.

```text
/opendefend $opendefend-reversing-review Compare the supplied Ghidra and TDC evidence.
```

For malware and living-off-the-land reviews, try the [worked Sysmon, Linux audit and malware examples](docs/malware-and-lotl.md). Choose **LOLBin** to verify one utility, **LOLBAS** for Windows activity, **GTFOBins** for Unix activity or **Living off the land** to compare hosts and sessions.

In Case chat, choose a model provider and prefix your question with `/opendefend`. After approval the server includes the built-in skill instructions with the reviewed text. Offline chat supports its usual case questions with the same prefix. See [client setup](docs/reference.md#skills-and-tests) for global installation.

## Investigate DEMO-42

### 1. Check what each sensor saw

In **Investigations**, compare the three rows in the UTC timeline. Splunk recorded a file write on `LAB-01`. That leaves execution on that host unconfirmed. On `LAB-02`, the Defender XDR and CrowdStrike process start reports are one second apart. Check the original process identifiers before counting two executions.

Select **Cite** beside `mde:3`, then open **Findings**. The entry carries the timestamp, host, event and source line. Keep your interpretation in a separate note.

### 2. Ask a narrower question

Open **Case chat** and enter `Process starts host:LAB-02`. The default local rules return the two matching records. Ask `Next steps` to see the follow-up for each host.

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
