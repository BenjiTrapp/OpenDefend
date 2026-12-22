# OpenDefend reference

[Back to the README](../README.md) · [Quick start](../README.md#quick-start) · [Walk through DEMO-42](../README.md#investigate-demo-42)

Run the commands below from the repository root. Unless a platform is specified, the shell examples use Bash.

- [Installation and launch](#installation-and-launch) · [Local lab launch](#local-lab-launch)
- [Workspace views](#workspace-views) · [Malware Lab](#malware-lab) · [EDR and SIEM exports](#edr-and-siem-exports)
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

## Malware Lab

Open [Malware Lab](http://127.0.0.1:8765/#lab) with an active case. Link a SHA-256 or select a local sample to calculate it. File inspection reads bytes locally and never executes the sample.

- **TDC** — Import a network report JSON or retrieve an existing matching run via MCP. OpenDefend automatically checks timing by process and destination. A periodic candidate needs at least five distinct timestamps, a mean interval of at least one second and a coefficient of variation at most 0.20. Simulated destinations are excluded from this calculation. Regular polling can be benign. Review the referenced events and TDC flags before citing a finding. A sample alone provides no network history.
- **REA** — Import a [reviewed static observation](#edr-and-siem-exports). Record the source location and limitations so the next analyst can check whether the code path was reachable.
- **Ghidra** — Check the local installation via MCP or set `GHIDRA_HOME` to the installation directory. For read-only project summaries set `OPENDEFEND_GHIDRA_PROJECT` to an existing .gpr file and `OPENDEFEND_GHIDRA_PROGRAM` to the exact root-level program name before starting OpenDefend. Close the project in Ghidra first. The adapter reads existing analysis. Alternatively run [OpenDefendReport.java](../web/ghidra/OpenDefendReport.java) from Ghidra Script Manager and import the JSON. Keep the original reports separately for verification.
- **Investigations** — Track tasks and filter the timeline. Preview endpoint CSV matches before adding them to the case. Review lab and production evidence separately in Findings and verify file hashes in Evidence.

## Providers and MCP

The provider wizard adapts [OpenHack's three-step onboarding](https://github.com/openhackai/OpenHack/blob/f3bc681f58/web/src/components/Onboarding.tsx) with its [original stylesheet](https://github.com/openhackai/OpenHack/blob/f3bc681f58/web/src/components/onboarding.css) and four provider icons under the [MIT license](../web/OpenHack-LICENSE.txt). Choose a provider, model and MCP tools, then review and apply to this tab. The four main cards cover OpenAI API, Anthropic API, Codex and Claude Code. **More providers** includes AWS Bedrock, OpenCode, Ollama, Morph, hosted APIs, custom endpoints and offline rules. The [MCP wizard](http://127.0.0.1:8765/#mcp) retains the current provider.

- API integrations use server environment variables such as `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` and `MORPH_API_KEY`. Optional tab overrides for OpenAI and Anthropic are kept in page memory until reload or provider change. They travel to the local server with each approved request. They are excluded from backups. Do not enter credentials in case fields or chat.
- Hosted providers use `<PROVIDER>_API_KEY` and optionally `<PROVIDER>_MODEL`. Prefixes include OPENROUTER, TOGETHER, FIREWORKS, GROQ, DEEPSEEK, MISTRAL, XAI and CEREBRAS. Use `CUSTOM_ENDPOINT` with the full HTTPS or loopback URL and `CUSTOM_API_FORMAT=chat` or `responses`. Set `CUSTOM_API_KEY` for bearer authentication, optionally `CUSTOM_KEY_HEADER` for a raw custom header, or omit the key. Ollama defaults to the local chat completions endpoint on port 11434.
- AWS Bedrock uses boto3 Converse, the standard AWS credential chain, a configured region and a compatible model or inference profile ID. Codex, Claude Code and OpenCode use installed CLIs and their own accounts. A detected executable or key does not establish authentication, quota or reachability. Provider charges and retention depend on the account. Only use trusted clients and approved, sanitized text.
- **Case chat** uses local rules by default. Model requests include the reviewed question and editable case counts. Each request is independent. Tool output and raw evidence are never forwarded automatically. Save model output as a hypothesis and MCP output as an unverified finding only after review.

The built-in MCP server uses stdio. **Malware Lab** and **Case chat** expose configured actions. **Check tools** lists advertised names without invoking them. TDC reads the local dashboard on port 9000. With `--tdc-dir` it uses the checkout's MCP server for status, Sysmon statistics and existing results. The default export adapters read `.opendefend/exports/<lowercase-sha256>/` or the equivalent directory under `OPENDEFEND_EXPORTS`. Use `splunk.csv`, `mde.csv`, `sentinel.csv`, `crowdstrike.csv`, `elastic.csv`, or analyst-reviewed `rea.json` in the REA summary format below and `ghidra.json` from the Ghidra script. The per-file limit is 16 MiB. Export adapters do not query live services.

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

`bin/opendefend-start` serves the static workspace on loopback, prepares the three skills for OpenCode, Codex and Claude Code, and can launch a local AI client. The core HTTP server uses the standard library. Run init for model and MCP dependencies. If Pillow or PyYAML is missing, the launcher creates `.venv` and installs `requirements.txt` unless `--no-install` is set.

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

- **OpenCode:** the project config `.opencode/opencode.json` selects the `opendefend` primary agent, and `.opencode/skills` links all three skills. In the TUI choose any configured model, including local providers, with `/models`. One-shot runs use `--run --model provider/model`. Existing OpenCode versions may expose `$opendefend` or `@opendefend` as the skill reference.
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
- **Malware Lab** separates TDC and REA. **Findings** records analyst notes. **Evidence** contains snapshots, the analysis journal, source hashes and case JSON.
- **Threat Hunting** offers downloadable queries and a combined JSON export. **Detection Engineering** provides a Sigma draft. Case exports include all built-in drafts. Validate the target schema and time window before use. No search runs automatically.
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

Review the [CSIRT skill](../skills/opendefend/SKILL.md), [BloodHound coverage skill](../skills/opendefend-bloodhound-quality/SKILL.md) and [change review skill](../skills/opendefend-bloodhound-review/SKILL.md). On Linux, link them into an available skills directory and start a new session.

```bash
mkdir -p "$HOME/.agents/skills"
for skill in opendefend opendefend-bloodhound-quality opendefend-bloodhound-review; do
  ln -sT "$PWD/skills/$skill" "$HOME/.agents/skills/$skill"
done
python3 -B -m unittest discover -s tests
node tests/workspace.test.js
```

The architecture draws on [OpenHack](https://github.com/openhackai/openhack), [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) and the [public cybersecurity skill collection](https://github.com/mukul975/Anthropic-Cybersecurity-Skills). OpenDefend uses separate artifact and incident harnesses with shared case handling and a local web workspace.
