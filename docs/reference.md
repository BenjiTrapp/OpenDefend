# OpenDefend reference

[Back to the README](../README.md) · [Quick start](../README.md#quick-start) · [Walk through DEMO-42](../README.md#investigate-demo-42)

Run the commands below from the repository root. Unless a platform is specified, the shell examples use Bash.

- [Installation and launch](#installation-and-launch) · [Local lab launch](#local-lab-launch)
- [Workflow canvas](#workflow-canvas) · [Workspace views](#workspace-views) · [Malware Lab](#malware-lab) · [EDR and SIEM exports](#edr-and-siem-exports)
- [Investigation bundles](#create-an-investigation-bundle) · [Evidence capture](#evidence-capture-and-documentation) · [Verification](#verify-before-handoff)
- [Providers and MCP](#providers-and-mcp) · [Model clients](#start-the-workspace-and-connect-models) · [Optional integrations](#optional-integrations)
- [Skills and tests](#skills-and-tests)

## Installation and launch

Run from the repository root with Python 3.10+ and venv support. The installer uses a project-local Python environment, creates the bundled MCP profiles, and keeps machine-specific paths under ignored `.opendefend/`. It does not start a VM, execute samples, connect accounts or run searches.

| Platform | Install | Start |
|---|---|---|
| Windows PowerShell | `py -3 bin/opendefend init` | `py -3 bin/opendefend-start --client none` |
| macOS / Linux | `python3 bin/opendefend init` | `python3 bin/opendefend-start --client none` |

Open the [provider wizard](http://127.0.0.1:8765/#settings) in a new tab on the running server. A file URL or demo only previews the wizard. Stored cases are browser-origin specific. Export a backup from the original workspace before switching to another origin.

```bash
bin/opendefend init --check
bin/opendefend init --tools codex claude opencode tdc
bin/opendefend init --tdc-dir ../transportable-detonation-chamber
bin/opendefend init --mcp-config /trusted/mcp.json --exports /approved/exports
bin/opendefend init --archive ghidra /trusted/ghidra.zip "$VERIFIED_SHA256"
bin/opendefend init --rea-launcher /absolute/path/to/rea-launcher
```

On Windows prefix the commands with `py -3`. Select only the tools you trust. Missing AI clients use npm in `.opendefend/clients`. TDC uses the supplied checkout, a sibling checkout, or a fresh Git clone of the upstream default branch. The installer installs its Python dashboard and MCP dependencies. VM setup is separate. Use a reviewed checkout for controlled installations. The optional portable ZIP installer accepts `ghidra`, `rea` and `splunk`, checks an independently obtained digest, and extracts under `.opendefend/tools`. It does not install a JDK, native installers, plugins, licensed services or system packages. Provide those separately when required. Repeating init preserves existing settings unless explicitly changed. Windows without symlink privileges uses skill copies.

## Reversing

Select **Lab & evidence → Reversing**. Link the sample SHA-256 in **Lab & tools** first. On an isolated workstation select an approved copy of up to 64 MiB and choose **Verify & map**. The browser verifies the case digest before parsing. File bytes stay local. The derived map is temporary. Save **Export layout JSON** before reloading and preserve the original separately.

- **Static file map** lists PE32/PE32+ sections or ELF32/ELF64 load segments, file ranges, virtual addresses, declared permissions, entry point and Shannon entropy. High entropy and writable executable regions are review cues only. Unrecognized formats still get a file-wide entropy measurement.
- **Address lookup** accepts hexadecimal VA, file offset and, for PE, RVA. It shows every matching declared range. A memory-only region has no file offset. Verify relocation and the Ghidra image base before comparing addresses. Truncated tables, unsupported counts and invalid file ranges may prevent mapping.
- [**Static PE lift and Karyo**](static-lift.md) compares bounded x86/x64 control flow and imports optional offline LLVM reports. Save the original comparison separately and review any journal summary.
- **Ghidra function index** requires a report from the current [Ghidra script](../web/ghidra/OpenDefendReport.java). Existing reports remain usable. Filter by function name, entry or incoming call site. A value such as `00000004 in 00000000` shows the call address followed by the containing function entry. The exporter reads up to 500 functions and 8 call sites among the first 64 references to each entry. Indirect calls may be absent.
- **Review** prepares a journal draft for the selected region or function. Check the observation, enter the analyst and tool version, then record it. The draft is temporary until saved. Keep production and lab conclusions separate.

## Malware Lab

Open [Lab & tools](http://127.0.0.1:8765/#lab) with an active case. Link a SHA-256 or select a local sample to calculate it. File inspection reads bytes locally and never executes the sample.

- **TDC** — Import a network report JSON or retrieve an existing matching run via MCP. OpenDefend automatically checks timing by process and destination. A periodic candidate needs at least five distinct timestamps, a mean interval of at least one second and a coefficient of variation at most 0.20. Simulated destinations are excluded from this calculation. Regular polling can be benign. Review the referenced events and TDC flags before citing a finding. A sample alone provides no network history.
- **REA** — Import a [reviewed static observation](#edr-and-siem-exports). Record the source location and limitations so the next analyst can check whether the code path was reachable.
- **Ghidra** — Check the local installation via MCP or set `GHIDRA_HOME` to the installation directory. For read-only project summaries set `OPENDEFEND_GHIDRA_PROJECT` to an existing .gpr file and `OPENDEFEND_GHIDRA_PROGRAM` to the exact root-level program name before starting OpenDefend. Close the project in Ghidra first. The adapter reads existing analysis. Alternatively run [OpenDefendReport.java](../web/ghidra/OpenDefendReport.java) from Ghidra Script Manager and import the JSON. Keep the original reports separately for verification.
- **Investigations** — Track tasks and filter the timeline. Preview endpoint CSV matches before adding them to the case. Review lab and production evidence separately in Findings and verify file hashes in Evidence.

### TDC controls and screenshots

Launch with `bin/opendefend-start --client none --tdc-dir ../transportable-detonation-chamber` for a trusted sibling checkout. The TDC dashboard listens on loopback port 9000. In **Lab & tools**, start TDC, check **Service status**, then use **Read TDC verdict** or **Find TDC runs**. The verdict summarizes the response for a hash. Confirm the specific run separately in the network report. The integration does not submit samples. TDC blocks framing, so **Open dashboard** opens its full controls in a separate tab.

**Read REA export** reads `rea.json` in the sample hash directory under `OPENDEFEND_EXPORTS`. Use **Attach screenshot** under a report to prefill the tool, location and report digest. Alternatively use **Screenshots** for any tool. Select one window with the browser picker or import an original PNG or JPEG up to 2 MiB. Check the preview and record the observation and limitations. The recorded time is the attachment time. Preserve original acquisition details in the journal.

Images count against browser storage. Export a backup immediately if the workspace reports temporary storage. Case JSON and backups contain the original images. Skill handoff includes metadata only for screenshots. A CLI bundle created with `--workspace` verifies image digests, preserves originals under `inputs/`, and includes the images and lab results in the offline report.

### Query designer

Select a case and open **Detection → Query designer**. Choose Splunk SPL, Defender or Sentinel Kusto KQL, Falcon LogScale CQL or Elastic Kibana KQL. Enter a question such as “Which hosts started PowerShell in the last 24 hours?” and optionally specify an index or known fields. **Model settings** configures the provider. **Review AI request** lets you redact the prompt before approval. The designer adds no automatic case context. Check the draft, edit it and save a copy to the case. Manual drafts work offline without a sample hash. Bundles preserve saved drafts in `queries/`. The designer never executes queries.

## Syntax highlighting

OpenDefend highlights queries, Sigma drafts and JSON locally. The query editor uses the selected platform. In **Reversing**, function names and addresses have distinct colors. In **Findings** and the analysis journal, use backticks for inline code or a fenced block with a language label. For example, paste this into a finding to highlight a small assembly excerpt as you type.

````markdown
Check the value at `0x140001170`.

```asm
mov eax, 1  ; example only
ret
```
````

Other labels include `c`, `python`, `powershell`, `bash`, `json`, `yaml`, `sigma`, `yara`, `sql`, `kql`, `spl` and `cql`. Use `text` for plain output. Colors are a reading aid and do not validate syntax. Copy and export use the underlying text. Offline HTML reports apply colors during export and require no scripts.

## Workflow canvas

Open a case and select **Casework → Workflow canvas**. Try **Case overview** in the synthetic demo. Set a goal, run the workflow, select an output and choose **Export .ipynb**. The goal guides prompt steps. Other steps use the explicit connections and settings.

- Use **New from template** for a separate graph. Choose **Blank canvas** to start from scratch. Each case supports 30 graphs of up to 24 steps each.
- Select a step and **Add step** to extend that branch. Use **Connect inputs** to join branches or remove links. A join concatenates rows. Overlapping inputs may count the same record more than once. Move steps by dragging or using arrow keys. **Arrange** restores the automatic layout.
- **Run workflow** processes the entire graph in dependency order. A failure stops subsequent steps. Inspect partial results or export them before changing the definition. Definitions, including goals and prompt text, save in the case. File selections and run results clear when you leave this view or switch workflows.

| Source or step | Input and limits |
| --- | --- |
| Raw logs → Sysmon | UTF-8 JSONL, one Sysmon event per line. Supports flat EventID fields, Event.System and winlog.event_id. Check provider and timestamps. |
| Raw logs → auditd | Linux audit text with type and msg=audit(timestamp:serial). Counts records. Correlate serials before drawing conclusions about actions. |
| Raw logs → Filter | UTF-8 lines or JSONL up to 4 MiB, 10,000 rows and 32 KiB per line. Filters match literal text. Missing time offsets leave UTC empty. |
| Splunk | Link the case SHA-256. Select a projected CSV with epoch,host,sha256,kind or confirm the configured Splunk endpoint_export action. The built-in adapter reads a local CSV. A live read needs an approved read-only MCP adapter returning matching sha256 and events. No SPL is submitted by the canvas. |
| Binary layout | **Static file review** maps PE sections and ELF load segments, then groups them by permissions. Link the sample SHA-256 before running. Export a notebook for a snapshot of the results. |
| File fingerprint | Select an approved copy up to 64 MiB in an isolated environment. Check the local SHA-256 and file header. |
| Malware reports | Use existing TDC, REA and Ghidra summaries from Lab & tools. No sample execution. |
| Group & chart | Choose a field. Counts remain separated by evidence stream. The chart passes rows through for subsequent steps. |
| AI prompt | Configure a provider in Settings first. Review each request, including the goal, prompt, top groups and any prior AI excerpts. Remove sensitive data before sending. Model output is a hypothesis. |

The notebook includes the graph, timestamps, available source digests, up to 100 groups and 20 sample rows per step. Raw lines are omitted. Treat the export as sensitive. The Python cells redraw the top 12 counts without network access. They do not repeat collection or model requests.

## Obsidian snapshots

Use a private, approved local vault. Obsidian sync, plugins and backup services may copy the contents. Exports are unencrypted. No API key, Obsidian plugin or running Obsidian process is required.

```bash
bin/opendefend-start --client none --obsidian-vault "$HOME/Documents/IncidentVault"
```

Pass an existing folder outside the served web directory. Alternatively set `OPENDEFEND_OBSIDIAN_VAULT`. The workspace accepts exports only from a matching IPv4 loopback origin. Select **Obsidian** in the header, check the scope and destination, then **Push to vault**. **Download ZIP** works with the local server even without a configured vault. Extract the full folder into the vault.

Each export creates a new dated snapshot with a unique suffix. Start at `Index.md`. Relative links lead to case notes, inventories, production timelines, lab reports, journal entries, findings, assessments, tasks, workflows and fenced query drafts. Original screenshot attachments are checked against the stored SHA-256 before publication. Source filenames and case IDs cannot select filesystem paths. Earlier snapshots are left intact.

- **Restore** by importing `workspace.json` in OpenDefend or the individual `Case-001/case.json`. Use a workspace without conflicting case IDs.
- **Integrity** is recorded in `manifest.json`. These hashes describe the exported files. Retain the verified OpenDefend investigation bundle and original evidence separately.
- **Scope** is the current browser workspace, up to 500 cases and 32 MiB of request data per export. Select individual cases for larger workspaces. Samples, original external logs, unsaved chat and tool outputs, temporary file maps and notebook runs are outside the saved case. Save findings and journal entries before exporting.

## Additional MCP candidates

These are integration candidates reviewed against the documented interfaces. No third-party servers are installed by this list.

| Candidate | Use in OpenDefend | Integration boundary |
| --- | --- | --- |
| [Hayabusa MCP](https://github.com/msadigo/mcp-hayabusa) | Windows EVTX timelines and rule inventory via `scan_evtx` and `get_hayabusa_rules` | First choice for Windows cases. Requires Hayabusa and a fixed approved log source. Preserve the full report separately from the returned preview. |
| [AWS sample PCAP Analyzer](https://github.com/aws-samples/sample-pcap-analyzer-mcp) | Review recorded PCAP files and compare traffic timelines with TDC | Needs tshark. Limit the adapter to offline file analysis. Leave live capture and payload extraction disabled. |
| [ThreatFlux File Scanner](https://github.com/ThreatFlux/file-scanner) | File metadata and approved YARA matches over stdio | Restrict input to an isolated copy and vetted rules. Verify offline operation before use with case data. |
| [Obsidian MCP](https://github.com/cyanheads/obsidian-mcp-server) | Optional note search via Obsidian Local REST API | Separate from local snapshot export. Restrict any future search integration to an approved vault and read-only actions. |

OpenDefend can discover local stdio and loopback HTTP tools. The browser only supplies case SHA-256 and report ID placeholders to explicitly configured actions. Directory selection, arbitrary search arguments and structured import of new result schemas require an adapter or fixed server-side configuration. Check tool names and schemas against the installed version and validate with synthetic fixtures before enabling actions.

## Providers and MCP

The provider wizard adapts [OpenHack's three-step onboarding](https://github.com/openhackai/OpenHack/blob/f3bc681f58/web/src/components/Onboarding.tsx) with its [original stylesheet](https://github.com/openhackai/OpenHack/blob/f3bc681f58/web/src/components/onboarding.css) and four provider icons under the [MIT license](../web/OpenHack-LICENSE.txt). Choose a provider, model and MCP tools, then review and apply to this tab. The four main cards cover OpenAI API, Anthropic API, Codex and Claude Code. **More providers** includes AWS Bedrock, OpenCode, Ollama, Morph, hosted APIs, custom endpoints and offline rules. The [MCP wizard](http://127.0.0.1:8765/#mcp) retains the current provider.

- API integrations use server environment variables such as `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and `MORPH_API_KEY`. Optional tab overrides for OpenAI and Anthropic are kept in page memory until reload or provider change. They travel to the local server with each approved request. They are excluded from backups. Do not enter credentials in case fields or chat.
- Hosted providers use `<PROVIDER>_API_KEY` and optionally `<PROVIDER>_MODEL`. Prefixes include OPENROUTER, TOGETHER, FIREWORKS, GROQ, DEEPSEEK, MISTRAL, XAI and CEREBRAS. Use `CUSTOM_ENDPOINT` with the full HTTPS or loopback URL and `CUSTOM_API_FORMAT=chat` or `responses`. Set `CUSTOM_API_KEY` for bearer authentication, optionally `CUSTOM_KEY_HEADER` for a raw custom header, or omit the key. Ollama defaults to the local chat completions endpoint on port 11434.
- AWS Bedrock uses boto3 Converse, the standard AWS credential chain, a configured region and a compatible model or inference profile ID. Codex, Claude Code and OpenCode use installed CLIs and their own accounts. A detected executable or key does not establish authentication, quota or reachability. Provider charges and retention depend on the account. Only use trusted clients and approved, sanitized text.
- **Case chat** uses local rules by default. Model requests include the reviewed question and editable case counts. Each request is independent. Tool output and raw evidence are never forwarded automatically. Save model output as a hypothesis and MCP output as an unverified finding only after review.

The built-in MCP server uses stdio. **Lab & tools** and **Case chat** expose configured actions. **Check tools** lists advertised names without invoking them. TDC reads the local dashboard on port 9000. With `--tdc-dir` it uses the checkout's MCP server for status, Sysmon statistics and existing results. The default export adapters read `.opendefend/exports/<lowercase-sha256>/` or the equivalent directory under `OPENDEFEND_EXPORTS`. Use `splunk.csv`, `mde.csv`, `sentinel.csv`, `crowdstrike.csv`, `elastic.csv`, or analyst-reviewed `rea.json` in the REA summary format below and `ghidra.json` from the Ghidra script. The per-file limit is 16 MiB. Export adapters do not query live services.

For live integrations point `SPLUNK_MCP_URL`, `REA_MCP_URL`, `GHIDRA_MCP_URL` or another adapter's corresponding variable to a loopback Streamable HTTP endpoint. Discover tools first, then set the matching `*_MCP_ACTIONS` to a JSON object mapping trusted read-only tool names to fixed arguments. Alternatively use `--mcp-config`. This example illustrates the configuration shape. Replace example ports, executable paths and action names with those of your local services.

```json
{
  "mcpServers": {
    "splunk": {"url":"http://127.0.0.1:8101/mcp","actions":{}},
    "ghidra": {"url":"http://127.0.0.1:8102/mcp","actions":{}},
    "rea": {"command":"/absolute/path/to/rea-mcp","args":[],"actions":{"reviewed_summary":{"sha256":"$sha256"}}}
  }
}
```

With `init --mcp-config`, a stdio profile may also declare `"package":"distribution==1.2.3"` and a simple console-script name as `command`. This installs the explicitly pinned Python package into an isolated environment. Use trusted configuration only. Configure secret references via `passEnv` (stdio environment variable names) or `headerEnv` (HTTP header to environment variable name). Keep credentials out of configuration files. Browser requests cannot supply new commands, URLs or arbitrary tool arguments. A hash placeholder requires confirmation. Tab selections control visibility, while the server allowlist controls execution. Only enable reviewed read-only actions.

## Create an investigation bundle

Use Python 3.10+ and Node.js 18+ for the bundle. Opening the static workspace directly requires neither. Run this Bash example after installation, or install the dependencies from `requirements.txt` in a virtual environment first.

```bash
hash=$(printf 'a%.0s' {1..64})
run=$(mktemp -d)
python3 bin/opendefend INC-1 "$hash" --bundle "$run/case" \
  --splunk tests/fixtures/events.csv \
  --journal tests/fixtures/journal.jsonl > "$run/result.json"
echo "$run/case/report.html"
```

Open the HTML file or import the generated case.json in the workspace. A case ID and SHA-256 with just `--bundle NEW_DIRECTORY` are sufficient to prepare searches before evidence arrives. Use a new directory for each run. Restrict access to case folders, stdout and downloads. The CLI writes structured JSON to stdout. Without `--bundle`, use one or more source exports and optionally `--html NEW_FILE` for the standalone report.

| Output | Contents |
|---|---|
| queries/ | Five hash searches for Splunk, Defender, Sentinel, Falcon and Elastic plus an experimental Sigma rule |
| inputs/ | Byte copies of supplied exports, the optional journal and any explicitly supplied attachments |
| case.json | Workspace import with source references, saved drafts, inventory and analysis entries |
| analysis.json | Static and lab observations, journal and next steps |
| timeline.json | UTC timeline with separate production, analyst and collection stream labels |
| journal.jsonl | Combined analyst and tool collection entries, suitable for reuse |
| activity.json | Bundle operations, input hashes, generated drafts and capture activity |
| report.html | English handoff report with escaped evidence text |
| screenshots/ | Paginated PNG evidence sheets and an optional browser screenshot |
| manifest.json | SHA-256 for each output except the manifest itself |

### Evidence capture and documentation

Each bundle automatically renders evidence sheets with Pillow. The Evidence tab renders the current view locally and supports **Save PNG**. These images represent supplied data. They cannot reconstruct a third-party tool screen. The harness automatically attempts a full-page screenshot of the expanded local report with offline Playwright Chromium. The CLI, activity log and manifest distinguish a real browser capture from unavailable or disabled capture. Use `--browser` to require success or `--no-browser` to skip this step. Install browser support in the harness environment with the following commands.

```bash
python3 -m pip install playwright
python3 -m playwright install chromium
```

Use **Evidence → Analysis journal** to record reversing or forensic work. Each saved entry includes UTC recording time, sample hash, analyst, tool, version, action, source location, observation and limitations. Export JSONL and pass it to the next run with `--journal journal.jsonl`. See [the input example](../tests/fixtures/journal.jsonl). Use an ISO timestamp with an explicit offset for historical records. Keep observation time distinct from incident time.

To preserve a browser handoff, use **Export case** and add `--workspace case.json` with the same case ID and sample hash. This preserves the exported file, status, priority, notes, assessments and journal. Supply the original telemetry and lab files again for fresh correlation. Avoid passing the same journal twice. The harness keeps duplicate records.

Repeat `--evidence PATH` for original screenshots, logs and tool output. The harness copies regular files under neutral names and records their original names, sizes and hashes. It never runs those files. Treat copies as potentially harmful. The harness records exported files only. It cannot infer tool commands or analyst reasoning from file changes. Redact sensitive commands before writing notes.

### Automatically collect tool exports

Create a dedicated directory for one case and one tool. Configure the analysis tool to write completed reports, logs and screenshots there. Use a separate bundle destination. Using `run` and `hash` from the [bundle example](#create-an-investigation-bundle), this command collects existing files and watches for new or changed files for five minutes.

```bash
mkdir -p "$run/exports"
python3 bin/opendefend INC-1 "$hash" --bundle "$run/review" --collect "$run/exports" \
  --watch-seconds 300 --kind reversing --analyst "IR team" \
  --tool "Static review" --tool-version "1" > "$run/review.json"
```

Omit `--watch-seconds` for one pass. Use `--kind forensics` for forensic exports. The non-recursive poller skips hidden entries, links, nonregular files and common partial-download suffixes. It retains changed content with neutral filenames and records hashes, original names, sizes, collection times, declared tool versions and limitations. Use atomic renames from temporary files. Polling can miss short-lived intermediate versions. The collector does not execute files. Keep the originals until verification succeeds. The bundle is published only on completion. Interrupting between polls finishes with the versions collected so far.

### Verify before handoff

The CLI prints the manifest digest to stderr. Keep a protected copy separate from the bundle. The first command checks the files against the local manifest. For the second, set `trusted_digest` to the independently retained SHA-256.

```bash
python3 bin/opendefend verify "$run/case"
python3 bin/opendefend verify "$run/case" --manifest-sha256 "$trusted_digest"
```

Exit status 0 means file contents match. Status 1 reports changes, omissions or unexpected files. Status 2 indicates an invalid bundle, an incorrect manifest digest or a read error. An unpinned check compares against the local manifest only.

The bundle is a working record. Preserve original media and an independent protected copy of the manifest for integrity checks. The manifest is unsigned. It does not establish custody or time authenticity by itself.

## Start the workspace and connect models

`bin/opendefend-start` serves the static workspace on loopback, prepares the registered skills for OpenCode, Codex and Claude Code, and can launch a local AI client. The core HTTP server uses the standard library. Run init for model and MCP dependencies. If Pillow or PyYAML is missing, the launcher creates `.venv` and installs `requirements.txt` unless `--no-install` is set.

```bash
bin/opendefend-start                         # auto-launch a detected AI CLI in an interactive terminal
bin/opendefend-start --client none           # browser workspace only
bin/opendefend-start --client opencode       # OpenCode TUI with the opendefend agent and skills
bin/opendefend-start --client opencode --run --model ollama/gemma3:4b \
  "Use @opendefend to prepare a triage plan for INC-1."
bin/opendefend-start --client codex --model PROVIDER/MODEL
bin/opendefend-start --client claude --prompt "Review the exported case."
bin/opendefend-start --install-skills --setup-only   # link skills globally for all model CLIs
```

- **OpenCode:** the project config `.opencode/opencode.json` selects the `opendefend` primary agent, and `.opencode/skills` links all registered skills. In the TUI choose any configured model, including local providers, with `/models`. One-shot runs use `--run --model provider/model`. The project command in `.opencode/commands/opendefend.md` passes the full request to the main skill. OpenChamber uses the connected OpenCode project's commands. Global installation also links the command under `${XDG_CONFIG_HOME:-~/.config}/opencode/commands`. Existing files are preserved. Reload the client after installation.
- **Codex and Claude Code:** project skills are linked under `.agents/skills` and `.claude/skills`, and `AGENTS.md` (with `CLAUDE.md` symlinked to it) provides the shared instructions. Use `--install-skills` to link the skills into `~/.config/opencode/skills`, `~/.agents/skills`, `~/.claude/skills` and `${CODEX_HOME:-~/.codex}/skills` so OpenDefend also works from other case directories.
- **Other models or chat clients:** keep the server running with `--client none`, export a case from the workspace with **Skill handoff**, and paste it into the approved model session. No case data is sent automatically. The workspace has no authentication. Keep it on `127.0.0.1` and do not expose it to untrusted networks.
- The launcher prints the workspace URL (`http://127.0.0.1:8765/` by default) and stops the server when the AI client exits or on Ctrl+C. Use `--port 0` for any free port, `--no-browser` on headless hosts and `--verbose` for request logs.

The workspace can still be opened directly as `web/index.html`. The demo links use synthetic data without reading or writing saved cases. No server, account or model is required.

### Local lab launch

From the repository root, enable either or both buttons with trusted, absolute paths. Replace the REA example with a local executable that opens your analysis UI without arguments. Omit that flag if unavailable.

```bash
bin/opendefend-start --client none \
  --tdc-dir "$HOME/GitRepos/transportable-detonation-chamber" \
  --rea-launcher /absolute/path/to/rea-launcher
```

**Start TDC** uses `webui/app.py` with the TDC virtual environment or the OpenDefend interpreter, binding the dashboard to 127.0.0.1 on port 9000. **Open dashboard** also works for an existing local instance. **Start REA** runs the configured executable in its own directory. Use a graphical launcher or a wrapper that opens a terminal for interactive tools. The tools inherit the server environment and run with your permissions. Stop them separately. Only enable trusted installations on a trusted single-user machine.

The buttons send an empty same-origin POST to the loopback server. They pass no sample, hash or case data. No analysis or result import is triggered by OpenDefend. Opening the HTML file directly does not enable process launch.

### Workspace views

To preview a synthetic case, open one of these URLs in a new tab with the local server running. For an offline preview, append the same fragment to the local `web/index.html` URL and reload. A demo never reads or writes your saved cases.

[Evidence graph](http://127.0.0.1:8765/#demo-graph) · [Case chat](http://127.0.0.1:8765/#demo-chat) · [Evidence](http://127.0.0.1:8765/#demo-evidence) · [Knowledge](http://127.0.0.1:8765/#demo)

In the browser workspace, **Create case** only requires a case ID. Enable **Add a sample or SHA-256** to paste a known hash or select a sample to calculate its SHA-256 locally. The browser reads the file into memory without executing, uploading or saving it. Selecting a file replaces the manual hash. Hash-based hunt and Sigma drafts, CLI bundles and matching CLI imports require a hash.

- **Cases** filters by case ID, host or hash. **Investigations** shows next steps and the UTC event timeline. A case without production or lab data can be enriched with a matching CLI case ID and hash. Use a distinct ID for additional populated runs.
- **Lab & tools** separates TDC, Ghidra and REA. **Findings** records analyst notes. **Evidence** contains snapshots, the analysis journal, source hashes and case JSON.
- **Query designer** offers downloadable queries and a combined JSON export. **Detection Engineering** provides a Sigma draft. Case exports include all built-in drafts. Validate the target schema and time window before use. No search runs automatically.
- **Evidence graph** links sample, source and host. Select a host to inspect its evidence. Edges represent reports, not network connections. **Case chat** defaults to local keyword matching. Ask “Which hosts?”, “Process starts host:LAB-02”, “Journal”, “TTPs” or “Next steps”. Chat history stays in the tab.
- **TTPs & Hardening**, **BloodHound** and **Deception** support case-linked assessments. OpenDefend control recommendations are local interpretations. Require specific behavior evidence for each classification, and an AI context for ATLAS.
- **Skill handoff** downloads the case for manual review before sharing it with an approved AI session. The workspace sends no case data automatically.

Browser storage is unencrypted and depends on the profile, file location and available quota. Use a protected device and one editing tab. Export a backup before closing if the storage warning appears. Restore into an empty workspace. Existing German status labels are migrated. Original notes and imported evidence retain their language.

## EDR and SIEM exports

Use UTF-8 comma-separated CSV with headers. Splunk uses Unix seconds. The other sources accept ISO timestamps with offsets or 13-digit Unix milliseconds. Export flat raw values. Combine flags in the same run.

| Option | Language and data source | Columns |
|---|---|---|
| --splunk | SPL, Sysmon | epoch, host, sha256, kind (exact set) |
| --mde | [Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table), Kusto | Timestamp, DeviceName, SHA256, ActionType |
| --sentinel | [Sentinel](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents), Kusto | TimeGenerated, DeviceName, SHA256, ActionType |
| --crowdstrike | [Falcon LogScale](https://library.humio.com/crowdstrike-query-language/), CQL | @timestamp, ComputerName, SHA256HashData, #event_simpleName or event_simpleName |
| --elastic | [Elastic ECS](https://www.elastic.co/docs/reference/ecs/ecs-event), Kibana KQL | @timestamp, host.name, process.hash.sha256, event.category, event.type |

A filtered export cannot establish overall coverage. Verify missing SHA-256 values independently. Hostnames match exactly. Multiple providers may report the same event. Check original device identifiers before counting affected assets.

For `--tdc`, supply [TDC](https://github.com/BenjiTrapp/transportable-detonation-chamber) network report JSON from GET /api/network/report with the matching sample_sha256. Check run identity and simulated destinations. For `--rea`, supply an analyst-reviewed [REA](https://github.com/morluto/rea) summary using the following local schema. Replace HASH with the actual SHA-256.

```json
{"sha256":"HASH","location":"app.js:42","observation":"Reference to example.invalid","limitations":"Call path unverified"}
```

## Optional integrations

Import each output with **Import JSON**. Integration data stays in memory until reload and is excluded from case backups. Cite relevant records in the case before closing.

```bash
bin/opendefend integration mitre -o mitre.json
bin/opendefend integration bloodhound https://bh.example.org ENVIRONMENT_ID -o quality.json
bin/opendefend integration decoy TEST_FOLDER --owner CSIRT --plan OD-DF-01 -o decoy.json
```

- MITRE loads [ATT&CK](https://github.com/mitre-attack/attack-stix-data), [ATLAS](https://github.com/mitre-atlas/atlas-data) and [D3FEND](https://d3fend.mitre.org/resources/ontology/) on demand. Use `--from-dir DIRECTORY` for enterprise-attack.json, mobile-attack.json, ics-attack.json, ATLAS.yaml, d3fend.json and d3fend-full-mappings.json. Search techniques or relationships, up to 40 displayed results per search.
- BloodHound reads one page of up to 30 [data quality records](https://bloodhound.specterops.io/reference/data-quality/get-environment-specific-data-quality-stats). Set BLOODHOUND_TOKEN in the calling environment for the approved HTTPS origin only. It does not retrieve the graph or modify permissions.
- Deception creates a passive synthetic text file in an existing approved folder. OD-DF-02 and OD-DF-03 stage files locally for portal and AI test collections. No uploads or monitoring are performed. Test audit delivery separately. Check the manifest hash before removing the file.

## Skills and tests

Review the [CSIRT skill](../skills/opendefend/SKILL.md), [BloodHound coverage skill](../skills/opendefend-bloodhound-quality/SKILL.md) and [change review skill](../skills/opendefend-bloodhound-review/SKILL.md). The AI Analyst selector includes both BloodHound reviews and the specialists below. Choosing a specialist stores its name with a queued task. Explicit requests in isolated model chat include the base instructions and selected specialist. Automatic routing includes the full set.

| Analyst | Review question |
| --- | --- |
| [BloodHound · Inventory drift](../skills/opendefend-bloodhound-drift/SKILL.md) | Which changes reflect collection drift? |
| [BloodHound · IAM exceptions](../skills/opendefend-bloodhound-exceptions/SKILL.md) | Which exception groups need owner review? |
| [Deception · Control design](../skills/opendefend-deception-design/SKILL.md) | Which alert pipeline and rollback checks are required? |
| [Deception · Alert triage](../skills/opendefend-deception-alerts/SKILL.md) | Does the alert match an approved test or need escalation? |
| [Malware · Static triage](../skills/opendefend-malware-static/SKILL.md) | Which static observations are independently supported? |
| [Malware · Behavior timeline](../skills/opendefend-malware-behavior/SKILL.md) | Which runtime events belong to the same observed run? |
| [Malware · Capability analysis](../skills/opendefend-malware-analysis/SKILL.md) | Which implementation clues have a verified runtime effect? |
| [Living off the land · Activity chains](../skills/opendefend-living-off-the-land/SKILL.md) | Which native tool activity departs from normal operations? |
| [LOLBAS · Windows telemetry](../skills/opendefend-lolbas/SKILL.md) | What did the Windows binary, script or library actually do? |
| [LOLBin · Process identity](../skills/opendefend-lolbin/SKILL.md) | Is this the expected binary in its expected context? |
| [GTFOBins · Linux audit](../skills/opendefend-gtfobins/SKILL.md) | Which Unix tool actions and privilege changes succeeded? |
| [Reversing · Function evidence](../skills/opendefend-reversing-functions/SKILL.md) | Which call references support the proposed function role? |
| [Reversing · Static lift](../skills/opendefend-reversing-lift/SKILL.md) | Which conditions can be resolved from the supplied static evidence, and which paths remain open? |
| [Reversing · Cross-tool review](../skills/opendefend-reversing-review/SKILL.md) | Where do the tools disagree and which claims can be retained? |
| [ATT&CK · Behavior mapping](../skills/opendefend-attack-mapping/SKILL.md) | Which observed behaviors support an ATT&CK mapping? |
| [Detection · Telemetry review](../skills/opendefend-detection-review/SKILL.md) | Where did the evidence stop reaching the alert pipeline? |
| [Supply chain · Artifact provenance](../skills/opendefend-supply-chain/SKILL.md) | Which releases contain the disputed dependency? |
| [IR · Response handoff](../skills/opendefend-incident-response/SKILL.md) | What needs escalation, preservation or owner approval? |
| [Findings · Evidence validation](../skills/opendefend-finding-validation/SKILL.md) | Which findings survive independent evidence review? |
| [Purple team · Control review](../skills/opendefend-purple-report/SKILL.md) | Which exercise outcomes are supported by evidence? |

See [Defensive reviews](defensive-reviews.md) for worked cases, source revisions and license notices.

See [Malware analysis and living off the land](malware-and-lotl.md) for example inputs, expected decisions and source documentation.

On Linux, link them into an available skills directory and start a new session.

```bash
mkdir -p "$HOME/.agents/skills"
for folder in skills/opendefend*; do
  skill="${folder##*/}"
  ln -sT "$PWD/skills/$skill" "$HOME/.agents/skills/$skill"
done
python3 -B -m unittest discover -s tests
node --test tests/*.test.js
```

The architecture draws on [OpenHack](https://github.com/openhackai/openhack), [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) and the [public cybersecurity skill collection](https://github.com/mukul975/Anthropic-Cybersecurity-Skills). OpenDefend uses separate artifact and incident harnesses with shared case handling and a local web workspace.

## Deception task planner

Open **Knowledge → Deception**. Choose a Thinkst Canary sensor, a [Canarytoken](https://docs.canarytokens.org/guide/) (DNS, web or document), a file or directory audit control, a Honey SPN user, a decoy sign-in or a monitored group. Use an inventory alias such as `LAB_01`, an owner and a review date. Keep live token URLs, secrets and personal identifiers outside the plan.

**Add to investigation** saves a pending task for the active case. **Export plan** also works without a case. No token is issued, account provisioned, audit policy modified or query executed. The passive file staging command remains separate.

For Windows controls, choose Sentinel or Splunk and review the highlighted query. Open **Query designer** to retrieve saved drafts. Replace `REPLACE_VALUE` and the Splunk index, verify local field extraction, audit policy and log delivery, and test in an approved scope.

| Review | Windows Security signal | Filter |
| --- | --- | --- |
| File SACL | [4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663) | Object name |
| Directory SACL | [4662](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662) | Object name or identifier as logged |
| Honey SPN | [4769](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) | SID of the dedicated service account |
| Failed decoy sign-in | [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) | Target user name |
| Global security group membership addition | [4728](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management) | Target group SID |

### Optional BloodHound context

Load a pseudonymized OpenDefend `bloodhound-quality` report under **Optional BloodHound context** (up to 2 MB), or reuse one loaded through **Import JSON**. Select **Attach report reference** to opt in. The task retains the environment alias, export time, reported source digest and selected coverage summary. The digest identifies the original API response and cannot be verified from the wrapper alone.

Choose a single record and a recognized object count such as `users`, `groups` or `computers`. Check the collection window, unique population and filters against a separate inventory. Keep AD and Entra separate. Leave the denominator blank for incompatible scopes or unresolved duplicates. Missing counts, invalid totals and counts above inventory yield unknown coverage. Unrecognized schemas support reference-only attachment. Full graphs and account exports are outside this workflow. Object coverage cannot establish permission coverage or alert delivery.
