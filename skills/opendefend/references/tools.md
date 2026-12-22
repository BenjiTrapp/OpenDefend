# Evidence procedures

## Endpoint and SIEM

Use the workspace hunting drafts for the case hash. Verify the approved index, field mappings, sensor coverage, time zone and exact time range. Splunk assumes Sysmon EventCode 1 and an extracted Hashes field. Check coverage independently with a bounded search such as `index=INDEX EventCode=1 | stats count count(Hashes) by host`. Resolve the original Computer and ProcessGuid before examining parent, child, DNS and file events. A DNS response alone cannot establish transfer.

In Defender and Sentinel, KQL means Kusto Query Language. Kibana uses a different KQL. Check Timestamp versus TimeGenerated and the proportion of nonempty SHA256 values before filtering. For mixed cases inspect production.sources and cite source and CSV line. Compare original DeviceId, time and ReportId in Defender, or aid and process context in Falcon. Host and time alone cannot establish event identity. The graph shows data provenance. Require network evidence for communication claims.

## TDC

Use available read-only MCP tools such as `tdc_submissions()` and `tdc_detonation_results(sha256=…, pid=…)`. Confirm run ID and start time because PIDs can recur. The configured GET /api/detonation/results also supports submission. Confirm that the response matches the intended run. Match the network report using session, report ID and time. Convert local VM timestamps only when the offset is known.

Use the JSON output of GET /api/network/report?id=… for the CLI. Check process attribution, DNS names, network mode and incomplete flags. Exclude synthetic destinations in 198.18.0.0/15 and verify production activity independently. Do not start a sample.

## REA and forensics

Use a supported offline static analysis tool. For JavaScript, check for the installed analyze-javascript-application command. Avoid builds, dependency installation or runtime capture. Trace observed strings to functions and callers. Record module, location, call path, type of evidence and unsupported areas. Distinguish unused strings from reachable code. For disk or memory analysis, record image hash, acquisition method, partition or memory offset, tool version and time assumptions. Keep output files separate from originals.

## Offline correlation

From the skill folder run `python3 scripts/scope.py HASH export.csv --tdc report.json`. TDC is optional. CSV must be UTF-8 with exactly epoch (Unix seconds), host, sha256 and kind. Preserve matching rows including duplicates. Match runs manually. With a full OpenDefend checkout, use `bin/opendefend CASE HASH --bundle NEW_FOLDER --journal journal.jsonl --evidence output.txt` to preserve the journal, outputs, generated queries and derived snapshots. Verify the manifest against an independently protected copy.

## Continuous collection and handoff

With the full checkout, use the case harness with `--bundle NEW_DIRECTORY --collect APPROVED_EXPORT_FOLDER --watch-seconds 300 --kind forensics` and the analyst, tool and version flags. Watch only a dedicated case-specific folder. Keep original files. Use the reversing kind for static review output. The collector records file versions without executing them. Collection times are distinct from source event times. Record tool actions and conclusions separately in the journal. Check the browser capture status before claiming a browser screenshot. Store the manifest digest independently and run `bin/opendefend verify NEW_DIRECTORY --manifest-sha256 TRUSTED_DIGEST` before handoff. Escalate any missing, extra or changed files.
