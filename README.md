# OpenDefend

Local CSIRT workspace, case harness and Codex skills for incident triage, malware analysis and forensic documentation.

[Workspace](web/index.html) · [Evidence demo](web/index.html#demo-evidence) · [Graph](web/index.html#demo-graph) · [Case chat](web/index.html#demo-chat) · [Knowledge](web/index.html#demo) · [Example bundle](docs/example-bundle.zip) · [Example report](docs/example.html) · [Evidence PNG](docs/evidence.png)

## Create an investigation bundle

Use Python 3.10+ and Node.js 18+. The browser workspace itself requires neither. Run the following in a checkout with a Python environment containing the dependencies in requirements.txt.

```bash
python3 -m pip install -r requirements.txt
hash=$(printf 'a%.0s' {1..64})
run=$(mktemp -d)
bin/opendefend INC-1 "$hash" --bundle "$run/case" \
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

Use **Evidence → Analysis journal** to record reversing or forensic work. Each saved entry includes UTC recording time, sample hash, analyst, tool, version, action, source location, observation and limitations. Export JSONL and pass it to the next run with `--journal journal.jsonl`. See [the input example](tests/fixtures/journal.jsonl). Use an ISO timestamp with an explicit offset for historical records. Keep observation time distinct from incident time.

To preserve a browser handoff, use **Export case** and add `--workspace case.json` with the same case ID and sample hash. This preserves the exported file, status, priority, notes, assessments and journal. Supply the original telemetry and lab files again for fresh correlation. Avoid passing the same journal twice. The harness keeps duplicate records.

Repeat `--evidence PATH` for original screenshots, logs and tool output. The harness copies regular files under neutral names and records their original names, sizes and hashes. It never runs those files. Treat copies as potentially harmful. The harness records exported files only. It cannot infer tool commands or analyst reasoning from file changes. Redact sensitive commands before writing notes.

### Automatically collect tool exports

Create a dedicated directory for one case and one tool. Configure the analysis tool to write completed reports, logs and screenshots there. Use a separate bundle destination. This example collects existing files and watches for new or changed files for five minutes.

```bash
mkdir -p "$run/exports"
bin/opendefend INC-1 "$hash" --bundle "$run/review" --collect "$run/exports" \
  --watch-seconds 300 --kind reversing --analyst "IR team" \
  --tool "Static review" --tool-version "1" > "$run/review.json"
```

Omit `--watch-seconds` for one pass. Use `--kind forensics` for forensic exports. The non-recursive poller skips hidden entries, links, nonregular files and common partial-download suffixes. It retains changed content with neutral filenames and records hashes, original names, sizes, collection times, declared tool versions and limitations. Use atomic renames from temporary files. Polling can miss short-lived intermediate versions. The collector does not execute files. Keep the originals until verification succeeds. The bundle is published only on completion. Interrupting between polls finishes with the versions collected so far.

### Verify before handoff

The harness prints the manifest digest to stderr. Keep it independently. Compare with that trusted value for subsequent verification.

```bash
bin/opendefend verify "$run/case"
bin/opendefend verify "$run/case" --manifest-sha256 "$trusted_digest"
```

Exit status 0 means file contents match. Status 1 reports changes, omissions or unexpected files. Status 2 indicates an invalid bundle, an incorrect manifest digest or a read error. An unpinned check compares against the local manifest only.

The bundle is a working record. Preserve original media and an independent protected copy of the manifest for integrity checks. The manifest is unsigned. It does not establish custody or time authenticity by itself.

## Browser workflow

Open web/index.html with its adjacent scripts and stylesheet. The demo links use synthetic data without reading or writing saved cases. Reload after changing a demo fragment. No server, account or model is required.

- **Cases** filters by case ID, host or hash. **Investigations** shows next steps and the UTC event timeline. A case without production or lab data can be enriched with a matching CLI case ID and hash. Use a distinct ID for additional populated runs.
- **Malware Lab** separates TDC and REA. **Findings** records analyst notes. **Evidence** contains snapshots, the analysis journal, source hashes and case JSON.
- **Threat Hunting** offers downloadable queries and a combined JSON export. **Detection Engineering** provides a Sigma draft. Case exports include all built-in drafts. Validate the target schema and time window before use. No search runs automatically.
- **Evidence graph** links sample, source and host. Select a host to inspect its evidence. Edges represent reports, not network connections. **Case chat** uses local keyword matching. Ask “Which hosts?”, “Process starts host:LAB-02”, “Journal”, “TTPs” or “Next steps”. Chat history stays in the tab.
- **TTPs & Hardening**, **BloodHound** and **Deception** support case-linked assessments. OpenDefend control recommendations are local interpretations. Require specific behavior evidence for each classification, and an AI context for ATLAS.
- **Skill handoff** downloads the case for manual review before sharing it with Codex. The workspace sends no case data automatically.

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

Review the [CSIRT skill](skills/opendefend/SKILL.md), [BloodHound coverage skill](skills/opendefend-bloodhound-quality/SKILL.md) and [change review skill](skills/opendefend-bloodhound-review/SKILL.md). On Linux, link them into an available skills directory and start a new session.

```bash
mkdir -p "$HOME/.agents/skills"
for skill in opendefend opendefend-bloodhound-quality opendefend-bloodhound-review; do
  ln -sT "$PWD/skills/$skill" "$HOME/.agents/skills/$skill"
done
python3 -B -m unittest discover -s tests
node tests/workspace.test.js
```

The architecture draws on [OpenHack](https://github.com/openhackai/openhack), [ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra) and the [public cybersecurity skill collection](https://github.com/mukul975/Anthropic-Cybersecurity-Skills). OpenDefend uses separate artifact and incident harnesses with shared case handling and a local web workspace.
