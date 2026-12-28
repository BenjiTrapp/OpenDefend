# Static PE lifting

Use a verified copy on an isolated workstation. The built-in analysis reads an x86 PE32 or x64 PE32+ file and describes a small region of code. It follows direct branches and compares their original and simplified forms. An optional offline exporter brings LLVM evidence from [Karyo](https://github.com/eversinc33/Karyo/tree/f0ce70468491ebb4c734ed03906790259dff855b) into the same Reversing view.

## Compare a function

1. In **Lab & tools**, link the case SHA-256. In **Reversing**, select the corresponding file up to 64 MiB and choose **Verify & map**.
2. Under **Static PE lift**, enter a preferred virtual address at a known instruction boundary. The entry point is the default when present. The field suggests function entries from attached Ghidra reports. Verify image bases and use Address lookup to translate an RVA or file offset first.
3. Choose **Lift & compare**. Read the VA, file offset, instruction, intermediate form and next addresses together. A highlighted row changed during simplification. An excluded row was removed from the candidate graph under the stated assumptions.
4. **Accept preview** keeps the simplified view for this case in the current tab. **Roll back** returns to the original graph. **Compare again** reopens the preview. Neither changes the PE. A new mapping, lift attempt or reload discards the temporary comparison. Reselect the file after leaving the page.
5. **Export lift JSON** saves both graphs and the current selection. **Draft journal entry** copies a summary for review. Add the analyst and record the entry separately. Preserve the export alongside the original. Derived instructions, constants and IR may still be sensitive.

For example, the synthetic test starts with these instructions.

```asm
mov eax, 0xFFFFFFFF
add eax, 0x1
jne 0x14000100B
ret
```

The 32-bit addition wraps to zero and sets ZF. The candidate keeps the fallthrough to the return. The original graph retains the jump and its unsupported destination. This conclusion depends on the specified entry, fixed code and normal instruction completion. Another entry could reach the destination.

## Command line

Node.js 22 or later can run the same analysis without a browser or external packages. Supply an independently recorded case digest. Omit the address and limit to start at the PE entry with a budget of 256 instructions. The browser defaults to 128.

```sh
node bin/opendefend-lift "$CASE_SHA256" "$PE_COPY" 0x140001170 128 > lift.json
```

The report uses `opendefend.static-lift.v1`. Each row includes the original successors, remaining edges and an optional branch decision. The baseline uses breadth-first traversal with a shared budget of 1–256 decoded instruction starts. Edges can terminate at a gap. Stop counts include call boundaries, indirect transfers and gaps, excluding returns. A smaller graph alone cannot establish equivalence.

The built-in decoder recognizes selected 32/64-bit MOV, LEA, integer arithmetic, bitwise operations, IMUL, CMP, TEST, stack operations, NOP, ENDBR, direct branches, calls and returns. It models register constants, 32-bit zero extension and the zero flag. It can resolve JE/JNE. Other conditional branches keep both edges. At joins only agreeing incoming facts survive. Memory values, stack contents, exceptions, runtime relocation and self-modification are outside the model. The analysis stops at unsupported encodings, calls, indirect transfers and ambiguous or unavailable mappings. It never searches ahead for another instruction. The intermediate form is OpenDefend pseudocode. This feature does not implement VM devirtualization, emulation, SMT proofs or PE rewriting.

## Optional Karyo LLVM report

The separate [Python exporter](../bin/opendefend-karyo.py) targets the Karyo Python API at commit `f0ce704`. Karyo is optional and is never loaded by the workspace server. Run the exporter in a disposable, offline Karyo environment with a read-only evidence source, private scratch space and resource limits. Use the actual build identifier and a confirmed function VA. The output must be a new file.

```sh
python3 bin/opendefend-karyo.py "$CASE_SHA256" "$PE_COPY" 0x140001170 karyo.json --build "$KARYO_BUILD"
```

The exporter checks the sample digest, creates a temporary project, lifts up to 256 basic blocks with `mem2reg,dce`, applies `DEOBF_STANDARD_PIPELINE` and checks LLVM structure before and after. The experiment rolls back on exit. Each stage includes metrics, the full IR digest and up to 24,000 characters of text. A failure to verify structure prevents report creation. The exporter never requests emulation, code generation or a patch.

Open **Reversing → Karyo · LLVM comparison** and select the JSON file. The browser checks the declared sample hash, validates the report fields, hashes the report and checks each complete IR text against its digest. Truncated text cannot be rehashed as a full module. Treat the build label, source time and reported metrics as claims from the exporting environment. Preserve the original JSON and review the journal draft before recording it. LLVM counts and machine instruction counts use different units.

For AI Analyst, provide only reviewed, redacted excerpts with their provenance. The following prompt works with the evidence you supply.

```text
/opendefend $opendefend-reversing-lift Which branch decisions are justified? List the supporting addresses, gaps and next evidence needed.
```
