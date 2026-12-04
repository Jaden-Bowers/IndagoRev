# Project status and roadmap

IndagoRev is development software. This page separates what is implemented, what is partial, what is not implemented, and what the benchmark results actually mean.

The authoritative current contract is [`docs/current-capabilities.md`](../docs/current-capabilities.md). The long-range design is the [development plan](../kb/IndagoRev_Final_Development_Plan.md). The working backlog is [`docs/autonomy-roadmap.md`](../docs/autonomy-roadmap.md).

## What works today

These are implemented and have bounded development checks:

- **Native project and evidence store**: immutable SHA-256 artifacts, revisions, durable jobs, leases, recovery, append-only events, content-addressed evidence.
- **Native static engines**: XAIR, XAIR_CFG, AIRECE, XAIR_SYM, Z3 linked into the executable.
- **Static query surface**: inventory, semantics, CFG, functions, calls, xrefs, slices, paths, flow, taint, symbolic branches.
- **Ghidra adapter**: persistent Program/DecompInterface sessions, decompilation, p-code, tokens, types, variables, annotations, cancellation, saved sessions.
- **Static index**: entities, relations, claims, revisions, comparison, reindexing.
- **Runtime debugger sessions**: DbgEng on Windows, private GDB/MI on Linux; launch, attach, breakpoints, registers, memory, modules, threads, step, trace, capture, detach.
- **Captured-state symbolic analysis**: block-local branch solving, path conditions, slices, taint, source-to-sink, witness validation.
- **Instrumentation**: DynamoRIO block/effects telemetry, Frida recipes for modules, I/O, code, input, config, network, managed.
- **Runtime feedback**: captured-code reanalysis, module import, observed control-flow publication, write/execute links.
- **Bounded I/O experiments**: exact stdin/stdout/exit receipts, optional operator acceptance oracle.
- **Contained Linux helpers**: C17, C++20, Python 3, SMT2, Unicorn x86/x64; namespace/cgroup/seccomp isolation; explicit grants.
- **Managed and artifact analysis**: ILSpy metadata/decompilation/IL, bounded PDB mapping, CoreCLR EventPipe, archive/document/WASM inspection.
- **Enrichment**: capa capabilities, FLOSS strings.
- **Format metadata**: LIEF PE/ELF inventory, sections, libraries, resources, notes.
- **Offline network**: TShark PCAP/PCAPNG packet and stream evidence.
- **Knowledge workbench**: behaviors, hypotheses, products, validations, graphs, coverage, recognition, transforms, batches, bundles, retention.
- **Harness**: external and built-in ownership, proposals, actions, budgets, leases, reports, typed proofs, claim checks, report audits.
- **QEMU guests**: bounded Linux/WSL boot-disk experiments, KVM and selected TCG record/replay.
- **Terminal workbench**: projects, targets, functions, evidence, jobs, query, harness, detail.
- **Windows desktop GUI**: pair-reversing code views, source editor, quoted AI references, chat, Ghidra edits.
- **Pi frontend**: plain/tools/knowledge modes, direct native tools, host scripts, native knowledge retrieval.

## What is partial or experimental

- **Live model quality**: the controller and tool transport are tested, but live model reasoning is not qualified. Models have produced fabricated formats, incorrect address arithmetic, repeated invalid helper code, and reports that cite real evidence but draw wrong conclusions.
- **Built-in model coverage**: the current development profile uses a pinned OpenRouter DeepSeek model; earlier local Qwen runs are historical. Provider capability probes and tokenizer-specific context accounting are not qualified.
- **Proof generation**: typed proofs exist, but they are narrow. `verified_transformation` supports bounded decoder templates; `accepted_input` requires an operator oracle; `independently_graded_challenge_solve` requires a real evaluator.
- **Helpers**: Linux helpers are contained but not a malware VM. Windows-native generated helpers fail closed.
- **Guests**: QEMU guests are a narrow boot-disk profile, not general OS provisioning.
- **rr**: source-built Linux replay exists, but it is not a fully qualified shipped capability in every build.
- **Network**: offline packet dissection and API observations exist; live capture, process/packet joins, reliable flow incarnation, and complete protocol reconstruction do not.
- **Managed code**: ILSpy and CoreCLR observation exist; live Mono, legacy .NET Framework, Android runtime, and full managed-program understanding do not.
- **GUI**: Windows only; no Linux/macOS desktop backend, signing, or release qualification.
- **Packaging**: full bundles are large; redistribution qualification is incomplete.
- **Security**: host execution is not sandboxed; parser workers are not hostile-code sandboxes; system declarations are not provisioned labs.

## What is not implemented

- Universal unpacking, devirtualization, or protection recovery.
- Complete all-format FLARE-On coverage.
- General hostile-target containment on the host.
- Provider-attested disposable labs with reset attestation.
- Live packet capture with complete process/API joins.
- A general Android/Tizen/game-engine/HDL/legacy-machine runtime.
- Full C++ class reconstruction or complete exception-scope recovery.
- A unified authoritative IR that merges XAIR, Ghidra, and other backend semantics.
- Protobuf/gRPC; JSON is the implemented transport.
- A Linux/macOS desktop GUI.
- A stable MCP frontend in this repository.
- Production qualification, signing, and redistribution compliance.

## Benchmark status

There are two different benchmark stories. Do not mix them.

### The diverse static-profile subset

The [development subset evaluation](../docs/development-subset-evaluation.md) selected four challenges (2014 C1, 2014 C2, 2018 C1, 2024 frog) and ran a static-only Windows profile with a local model. The result was **zero answered reports from four attempted challenges**:

| Challenge | Terminal status | Generations | Native actions |
| --- | --- | ---: | ---: |
| 2014 C1 | `capability_blocked` | 12 | 5 |
| 2014 C2 | `budget_exhausted` | 16 | 3 |
| 2018 C1 | `budget_exhausted` | 16 | 5 |
| 2024 frog | `budget_exhausted` | 16 | 4 |

This is a failure-driven development baseline, not a solve-rate estimate. It measures the Windows static investigation profile, not the full Linux helper/dynamic capability ceiling. The failures exposed format routing, container/source access, partial-result strategy, and compact source reconstruction gaps.

### The matched Pi benchmark

The [development benchmark](../benchmarking/README.md) used four challenge input sets and a matched plain/tools/knowledge comparison. In the final retest, both the combined arm and plain Pi submitted **two correct answers out of four**. Combined took 518 seconds and 561,454 tokens; plain Pi took 486 seconds and 572,399 tokens. Neither 2014 case was solved.

Those are reviewed correct answers, not independently certified solves. One run per case and an unsnapshotted host do not establish statistical causality.

### The frozen catalogue

- Frozen active catalogue: `flare-on-2014-2024-active116-v1`, 116 challenge identities across eleven editions.
- 2025 is held out and rejected by the current freeze command.
- Three known local omissions are explicitly excluded, not silently dropped.
- The catalogue identity is a SHA-256 over the complete catalogue including missing entries.
- Availability means container listing succeeded, not that every environment is supported.
- Synthetic diagnostics do not contribute to the FLARE-On denominator.

The catalogue and grading contract are in [`docs/flare-on-benchmark.md`](../docs/flare-on-benchmark.md).

## How to read benchmark claims

Ask:

1. **What was the profile?** Static-only, helpers allowed, runtime execution allowed, or full lab?
2. **What was the model?** Exact ID, quantization, context, output cap, temperature, seed.
3. **What was the budget?** Generations, native actions, wall time, tokens.
4. **Was the answer independently graded?** A model-authored answer is not a grade.
5. **Was the benchmark frozen?** Changing membership after seeing results invalidates comparison.
6. **Was the host snapshotted?** One run per case is not a statistical result.
7. **Was target execution allowed?** Static-only and dynamic profiles answer different questions.
8. **Were public challenge answers in the model's training data?** Public FLARE-On cannot prove absence of exposure.

A correct answer is not automatically a verified solve. A failed run is not automatically evidence that the challenge is unsolvable.

## Roadmap themes

The working backlog groups the remaining work into these themes:

1. **Finish the deterministic harness action envelope.** Reuse knowledge publication, transforms, and finite validators through durable proposals, shared budgets, cancellation, and crash-safe dispatch. Preserve failed approaches and counterexamples.
2. **Target-system manifest and disposable-lab lifecycle.** Allocate, attest/preflight, run, collect, reset, verify reset, release. Quarantine failed resets. Static scope is an input to containment, not proof of it.
3. **Runtime/helper actions under predeclared grants.** Connect debugger, Frida, DynamoRIO, capture/reanalysis, and symbolic tools to the harness with explicit grants and cleanup. Never add another reasoning owner.
4. **Experiments and causal identities.** Persist process incarnation, thread/module lifetime, endpoint/socket generation, IPC identities, and code epochs. Join only when evidence supports the join.
5. **Network debugging.** Offline ingestion first, then lab-scoped capture, flow identity, API/packet correlation, and explicit loss/clock uncertainty.
6. **Enrichment, managed code, and replay.** Integrate demonstrated needs; keep native verdicts, provenance, compatibility limits, and licenses.
7. **Task-focused semantic recovery.** Improve external-call models, constrained symbolic slicing, concrete witnesses, input constraints, unpacking, runtime-generated code, finite state/protocol reconstruction, and partial VM-handler recovery.
8. **Selected protected-system observation profiles.** Only behind provisioned lab capabilities. Measure missing events, timing changes, and unavailable server/device behavior.
9. **Behavioral acceptance and honest stopping.** Machine-readable obligations, independently supplied verifiers, finite tested-equivalence labels, contradiction reopening, stale-claim invalidation, and explicit environment gaps.
10. **Optimization after the harness implementation.** Profile cold/warm startup, hashing, query plans, serialization, and payload extraction before changing behavior. Preserve tools, isolation, source/license obligations, and raw-evidence access.

## How to contribute or report a problem

- Keep the distinction between evidence, claims, and verification intact.
- Do not relabel a planned capability, mock response, or finite fixture as a universal solve.
- Preserve user changes and local data.
- Do not delete staged engines, challenge archives, or analysis history to make room.
- Include the exact executable, capabilities output, command, workspace state, and relevant evidence IDs when reporting a problem.
- For documentation fixes, point to the engineering contract that disagrees.

## What “done” would look like

Not “the model can solve everything.” A realistic completion target is:

- Reliable understanding demonstrated through correct answers and reproducible behavior.
- Honest reporting when evidence, environment access, or tool support is insufficient.
- Independent grading for claims that need it.
- Explicit gaps instead of confident prose.
- A disposable lab for untrusted targets.
- A frozen benchmark and a measured, reproducible evaluation.

That is the standard the engineering docs are written against, even where the current implementation falls short.
