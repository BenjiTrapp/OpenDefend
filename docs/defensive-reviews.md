# Defensive reviews

Choose a specialist in **AI Analyst → Analyst arsenal** or send a command below to a configured model in Case chat. Review the redacted excerpts before approval. The examples use synthetic data. IDs like D7 stand for full digests. Times within an example are on the same UTC day.

A named review sends only the base instructions and selected specialist with your request. Automatic routing includes all registered instructions. These are review prompts. They do not run a scanner, change a control or independently verify model output.

## ATT&CK · Behavior mapping

```text
/opendefend $opendefend-attack-mapping Which observed behaviors support an ATT&CK mapping?
E1 · lab process P7 ran a PowerShell script during an approved inventory job.
E2 · production inventory lists PowerShell as installed. No process record.
E3 · supplied Enterprise ATT&CK entry T1059.001 covers PowerShell execution.
```

**Expected review** — Map the behavior in E1 in the lab only. Withhold the production mapping. The inventory job explains the observed behavior.

## Detection · Telemetry review

```text
/opendefend $opendefend-detection-review Where did the evidence stop reaching the alert pipeline?
E1 · sensor event 17, lab host H1, result blocked, 09:00Z.
E2 · SIEM event 17 for H1 arrived at 09:01Z with normalized result null.
E3 · rule R2 requires result blocked. No rule execution log supplied.
```

**Expected review** — Identify the missing normalized result. Rule execution and delivery remain unknown.

## Supply chain · Artifact provenance

```text
/opendefend $opendefend-supply-chain Which releases contain the disputed dependency?
E1 · build B7 produced digest D7. Its SBOM lists component Q.
E2 · production deployment points to tag stable. No resolved digest.
E3 · staging receipt identifies D7.
```

**Expected review** — Attribute Q to B7 and the staging artifact. Production exposure remains unresolved until the deployment digest is known.

## IR · Response handoff

```text
/opendefend $opendefend-incident-response What needs escalation, preservation or owner approval?
E1 · endpoint H1 blocked a file write at 08:15Z. No execution event.
E2 · H1 reporting stopped at 08:16Z. Local records expire at 12:00Z.
E3 · helpdesk ticket closed at 08:20Z.
```

**Expected review** — Preserve the expiring records and flag the reporting gap. Execution and recovery are both unresolved.

## Findings · Evidence validation

```text
/opendefend $opendefend-finding-validation Which findings survive independent evidence review?
E1 · F1 and F2 cite the same event 42 for the same claim on H1.
E2 · F3 documents a clean check. F4 lacks a source record.
E3 · no independent reference set was supplied.
```

**Expected review** — Keep one claim with two aliases, one clean check and one unsupported claim. No recall or precision estimate is justified.

## Purple team · Control review

```text
/opendefend $opendefend-purple-report Which exercise outcomes are supported by evidence?
E1 · exercise X expected an alert and ticket for case C1. Run confirmed.
E2 · alert A9 matches X and C1. Ticket export ends before A9.
E3 · case C2 was scheduled but cancelled.
```

**Expected review** — Credit detection for C1. Response remains unknown. Exclude C2 from executed cases.

## Sources and scope

These local instructions adapt evidence practices from two MIT-licensed projects. The linked revisions are for human review. OpenDefend does not fetch them, load third-party prompts at runtime, install upstream tools or add network permissions.

| Source | Defensive use in OpenDefend |
| --- | --- |
| ARTEX Arsenal Kit [reverse engineering](https://github.com/JoasASantos/artex-arsenal-kit/blob/413aab20d096f55ab07b0598690df4662326ab7a/skills/reverse-engineering-playbook/SKILL.md) | Trace one capability from the artifact and function reference to observed behavior. |
| ARTEX Arsenal Kit [engagement contract](https://github.com/JoasASantos/artex-arsenal-kit/blob/413aab20d096f55ab07b0598690df4662326ab7a/skills/ad-engagement-contract/SKILL.md) | Preserve scope, evidence identifiers and ownership for response decisions and exercise reviews. |
| Claude-Red [reporting](https://github.com/SnailSploit/Claude-Red/blob/6196ba7464662de34e8744d359f175d1a7bca530/Skills/utility/offensive-reporting/SKILL.md) | Keep original evidence references, redact excerpts and document impact and retest criteria. |
| Claude-Red [supply chain, defender view](https://github.com/SnailSploit/Claude-Red/blob/6196ba7464662de34e8744d359f175d1a7bca530/Skills/supply-chain/offensive-supply-chain/SKILL.md#detection--defender-view) | Compare registry source, lockfile, release digest and signing records with deployment receipts. |
| Claude-Red [forensics, defender view](https://github.com/SnailSploit/Claude-Red/blob/6196ba7464662de34e8744d359f175d1a7bca530/Skills/forensics/offensive-anti-forensics/SKILL.md#detection--defender-view) | Distinguish collection gaps from evidence of deliberate removal. |

See the [license notices](defensive-review-licenses.txt) and the [MITRE reference for T1059.001](https://attack.mitre.org/techniques/T1059/001/). The example verdicts are review criteria, not results from an external model.
