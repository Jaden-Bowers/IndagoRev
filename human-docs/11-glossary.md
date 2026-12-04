# Glossary

Terms are grouped roughly from core objects to analysis and trust concepts. Where a term has a precise engineering definition, the relevant doc is linked.

## Core objects

**Action**  
A normalized, bounded request executed by the harness. It is created from a proposal and has an ID, a budget, and a durable result. See [Harness and agents](06-harness-and-agents.md).

**Artifact**  
Immutable file content identified by its SHA-256. Import copies bytes into the project store; later analysis references the artifact rather than the mutable original path.

**Backend**  
A producer of analysis results, such as `xair`, `airece`, `sym`, `ghidra`, `ilspy`, `lief`, `capa`, `floss`, `wireshark`, or `runtime`.

**Claim**  
A statement attributed to a producer or caller, with subject, predicate, value, revision, source pointer, scope, and evidence dependencies. A claim is not a proof.

**Evidence**  
The durable raw result of analysis: JSON, text, bytes, a capture, a trace, or an experiment receipt. Evidence is immutable and hash-checked.

**Investigation**  
A bounded reasoning session with an objective, required facts, owner, budget, board, actions, events, and final report.

**Job**  
A unit of asynchronous analysis with a state, lease, events, and result. Jobs can be recovered if a worker dies, but recovery does not replay the analysis.

**Knowledge record**  
A higher-level record such as a behavior, hypothesis, question, summary, assumption, product, recognition, transformation, or validation. Knowledge is append-only and dependency-aware.

**Project**  
A named container for targets, evidence, jobs, knowledge, runtime sessions, and investigations.

**Proposal**  
The reasoning part of a harness action: gap, expected evidence, prediction, and fallback. It is recorded separately from the normalized action request.

**Revision**  
An immutable snapshot of analysis state. Evidence and claims are revision-scoped. “Current” means the latest successful or partial result for a scope.

**Target**  
A project-level reference to an imported file. Multiple targets can reference the same artifact.

**Workspace**  
The directory containing one or more projects, the SQLite databases, and the content-addressed store. Default: `.indago`.

## Analysis

**AIRECE**  
The integrated compact analysis engine and directed-flow surface. Linked into the native executable.

**CFG**  
Control-flow graph: functions, blocks, edges, calls, indirect candidates, dominators/postdominators, loops, and reachability.

**Decompilation**  
Recovering a higher-level representation from machine code. In IndagoRev, Ghidra provides the main decompiler view; AIRECE provides pseudocode views.

**DynamoRIO**  
A dynamic binary instrumentation engine used for executed-block and effects telemetry.

**Frida**  
A dynamic instrumentation toolkit used for bounded API, module, code, input, config, network, and managed-code recipes.

**Ghidra**  
An optional decompiler/analysis platform. IndagoRev drives a persistent headless Ghidra session and stores its results as evidence.

**GDB/MI**  
The GNU debugger machine interface used by the Linux runtime backend.

**DbgEng**  
Microsoft's debugger engine interfaces, used by the Windows runtime backend.

**ILSpy**  
A .NET decompiler/metadata worker used for managed assemblies.

**LIEF**  
A library for executable-format metadata: headers, sections, libraries, resources, and notes.

**capa**  
A capability-detection tool. Matches are leads, not proof of execution or maliciousness.

**FLOSS**  
A string-extraction tool with static, stack, tight, decoded, and all modes.

**TShark**  
The Wireshark command-line dissector used for offline PCAP/PCAPNG analysis.

**Symbolic analysis**  
Solving bounded constraints over lifted instructions. IndagoRev uses XAIR_SYM and Z3. Results are block-local and assumption-dependent.

**Taint**  
Tracking which inputs influence which outputs or branch conditions. Native taint labels are evidence, not a whole-program proof.

**Trace**  
A bounded sequence of single-stepped instructions or instrumentation events. Not record/replay and not complete execution history.

**Capture**  
A stopped-process snapshot of registers, flags, PC bytes, and selected memory. Captures seed symbolic analysis and can be reanalyzed statically.

## Trust and verification

**Accepted input**  
A proof kind requiring exact stdin bytes, a complete native I/O receipt, an operator oracle match, and a distinct negative control. See [Evidence and trust](08-evidence-and-trust.md).

**Audit**  
A read-only recheck of saved report citations against current evidence metadata. It does not rewrite the report or prove entailment.

**Check**  
A structured comparison of exact native operands (`equal`, `sum`, `contains`, `bits`). Passing a check does not prove the surrounding prose.

**Citation**  
A reference from a report claim to an evidence record. Citations check existence, scope, status, and freshness, not truth.

**Independent grading**  
An external evaluator checks an answer against hidden truth. Only this supports `verified_solve: true` in the current proof model.

**Observed output**  
A proof kind for an empirically observed scalar from a granted runtime session. It does not establish accepted input or universal behavior.

**Proof**  
A typed record connecting a question to a specific kind of evidence. Proof kinds are not a strength ladder; they answer different questions.

**Recovered candidate**  
A deterministic reconstruction from hash-pinned native evidence. A lead unless that exact proof kind was requested.

**Requirements verified**  
Every declared question has its exact matching proof kind. This does not imply independent grading.

**Verified solve**  
The strongest current label. It requires complete requirements and an `independently_graded_challenge_solve` proof.

**Verified transformation**  
A proof kind for a bounded static transformation whose native stores reproduce a Ghidra byte range and whose decoded value reaches a checked sink path. It does not prove input acceptance or grading.

## Runtime and isolation

**Bounded experiment**  
A harness- or operator-authorized runtime run with explicit target, engine, inputs, prediction, budgets, and cleanup. Not a sandbox.

**Contained helper**  
A generated C/C++/Python/SMT/Unicorn program run inside a Linux namespace/cgroup/seccomp profile. Not a malware VM.

**Guest profile**  
A declared QEMU boot-disk configuration. The current profile is narrow: raw x86 disk, 32 MiB RAM, one CPU, no NIC, 16 MiB image cap.

**Host execution**  
Running the target on the operator's machine. Not sandboxed.

**I/O receipt**  
A hash-pinned record of an exact stdin/stdout/stderr/exit run. Incomplete receipts cannot prove output or acceptance.

**Lease**  
A time-bounded ownership token for a harness investigation or a job. It provides local concurrency control, not remote authentication.

**Owner**  
The single reasoning entity for an investigation: `external` or `builtin`.

**Sandbox**  
A containment boundary. IndagoRev's host execution is not one; helpers and guests have limited profiles but are not general malware sandboxes.

**Session**  
A runtime debugger or instrumentation instance with a session ID, process/thread identities, and a lifetime.

## Index and knowledge

**Anchor**  
A location identity: artifact + address space + exact 64-bit virtual address. Anchors link backend views without asserting semantic equivalence.

**Entity**  
A normalized discovery such as a function, block, instruction, operation, SSA value, constant, string, symbol, type, variable, token, or evidence record.

**Freshness**  
Whether a record is current relative to pinned dependencies and analysis heads. Freshness is not truth.

**Graph**  
A bounded traversal over normalized relationships and location anchors. It does not prove path feasibility or cross-process causation.

**Relation**  
A normalized link such as a CFG edge, call, xref, membership, SSA definition/use, or memory effect.

**Scope**  
The set of imported components an investigation may touch. New imports do not silently expand it.

## Interfaces and formats

**JSON request**  
The CLI's main structured input. Request files are limited to 1 MiB. Output is JSON.

**MCP**  
Model Context Protocol. A future integration boundary; not implemented as a stable frontend in this repository.

**Pi**  
A coding-agent frontend used by IndagoRev for external-owner investigations. Requires Node and pinned packages.

**TUI**  
The ncursesw terminal workbench, `indago-tui`.

**GUI**  
The Windows desktop pair-reversing workbench.

**Protocol**  
In this repository, usually the JSON action/result/evidence boundary. Protobuf/gRPC are not implemented.

## Benchmark terms

**Catalogue**  
The frozen list of challenge identities and metadata. The active catalogue is `flare-on-2014-2024-active116-v1`.

**FLARE-On**  
A public reverse-engineering challenge series used as one evaluation source. Public challenges cannot prove absence of training-data exposure.

**Holdout**  
Material excluded from development and used later for evaluation. 2025 is held out.

**Matched comparison**  
A comparison that holds model, settings, seeds, tasks, artifacts, and budgets constant while changing one feature. A matched pair is not a causal claim by itself.

**Subset**  
A small selected set of challenges used for development. It is not representative of the full archive.
