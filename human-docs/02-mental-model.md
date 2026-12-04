# Mental model

This page explains the concepts behind the command names. If you understand the objects below, most of the CLI stops looking like a pile of unrelated verbs.

## The short version

IndagoRev is a **system of record for reverse-engineering evidence**. It does not replace Ghidra, XAIR, a debugger, or a model. It gives them a shared place to put results, a way to identify exactly what was analyzed, and a way to connect observations to conclusions.

```text
┌─────────────────────────────────────────────────────────────┐
│ One active reasoning owner                                  │
│   built-in model  OR  external agent/model                  │
└───────────────────────┬─────────────────────────────────────┘
                        │ asks for bounded work
                        ▼
┌─────────────────────────────────────────────────────────────┐
│ Investigation harness                                       │
│ proposals, actions, budgets, leases, reports, proofs        │
└───────────────────────┬─────────────────────────────────────┘
                        │ dispatches
                        ▼
┌───────────────┬───────────────┬───────────────┬─────────────┐
│ Static        │ Runtime       │ Helpers /     │ Managed /   │
│ backends      │ backends      │ guests        │ format      │
│ XAIR/AIRECE   │ DbgEng/GDB    │ C/C++/Python  │ ILSpy/LIEF  │
│ Ghidra/SYM    │ DynamoRIO     │ SMT/Unicorn   │ capa/FLOSS  │
│               │ Frida         │ QEMU          │ TShark      │
└───────┬───────┴───────┬───────┴───────┬───────┴──────┬──────┘
        │               │               │              │
        └───────────────┴───────┬───────┴──────────────┘
                                ▼
┌─────────────────────────────────────────────────────────────┐
│ Project store                                               │
│ immutable artifacts + evidence + revisions + indexes        │
│ + knowledge records + runtime sessions + investigations     │
└─────────────────────────────────────────────────────────────┘
```

## Core objects

### Workspace

A directory that holds one or more projects. The default is `.indago` in the current working directory. Override it with `--workspace DIR`.

The workspace contains the SQLite databases and the content-addressed object store. Treat it as durable project data, not a scratch directory. Back it up if the investigation matters.

### Project

A named container for related targets and analysis. A project can hold several executables, libraries, scripts, captures, and derived artifacts. The harness can scope an investigation to a subset of them.

```sh
indago project create --name demo
indago project show --project demo
```

### Target and artifact

A **target** is a project-level reference to a file. An **artifact** is the immutable content identified by its SHA-256. Import copies the bytes into the store and records the target row.

The same bytes imported twice still identify the same artifact. Different bytes get a different hash. This is why evidence can always say exactly what it came from.

```sh
indago target import --project demo --file sample.exe
```

Only native-file import is implemented. Archives are not expanded automatically.

### Revision

A revision is an immutable snapshot of analysis state. Every analysis job produces a revision and durable evidence. Older revisions remain available. “Current” means the latest successful or partial result for a particular artifact/backend/operation/address/view/argument scope.

Revisions matter because a later analysis can change the answer. A report that cites revision 3 is not automatically valid after revision 7. The report audit can detect stale citations.

### Job

Analysis runs as a job. Jobs can be synchronous (`action run`) or asynchronous (`action submit`). A job has a state (`queued`, `running`, terminal), a lease, events, and a result. If a worker dies, `job recover` marks its lease interrupted; it does not silently replay the work.

```sh
indago action submit --request action.json
indago job list --project demo
indago job show --project demo --id job_ID
indago job recover --project demo
```

### Evidence

Evidence is the durable raw result of an analysis: JSON, text, bytes, a capture, a trace, an experiment receipt. It is content-addressed and hash-checked. Evidence is not rewritten when a newer analysis disagrees; the newer analysis gets its own revision.

```sh
indago evidence list --project demo
indago evidence show --project demo --id ev_ID
```

The raw evidence is the source of truth. The normalized index and knowledge records are derived layers.

### Index entity, relation, and claim

The static index extracts structured records from native evidence:

- **Entity**: a function, block, instruction, operation, SSA value, constant, string, symbol, type, variable, token, or evidence record.
- **Relation**: a CFG edge, call, xref, membership link, SSA definition/use, or memory effect.
- **Claim**: a producer's statement at a location, with subject, predicate, value, revision, source pointer, and scope.

Backend facts are intentionally **not collapsed**. The same address may have one AIRECE entity and one Ghidra entity. That is a feature: it preserves disagreement instead of manufacturing a single authoritative view.

```sh
indago index entities --project demo --kind function
indago index relations --project demo --kind call
indago index compare --project demo --anchor loc_ID
```

### Knowledge record

Knowledge is the higher-level layer: behaviors, hypotheses, questions, summaries, assumptions, products, recognition records, transformations, and validations. Records are append-only revisions with dependencies and freshness checks. A model or operator can assert something; the assertion remains marked as an assertion unless an operation-owned validation creates a stronger record.

```sh
indago knowledge put --project demo --request knowledge.json
indago knowledge show --project demo --id kn_ID
indago knowledge impact --project demo --request impact.json
```

### Investigation

An investigation is a bounded reasoning session with an objective, required facts, budgets, an owner, a board, actions, events, and a final report. It is not a chat log. It is a durable state machine.

```sh
indago harness create --request create.json
indago harness show --project demo --id inv_ID
indago harness propose --request proposal.json
indago harness run --request run.json
indago harness finish --request finish.json
```

### Action and proposal

A **proposal** states a gap, expected evidence, prediction, and fallback. An **action** is the normalized bounded request that will actually run. The harness records both. This separation is deliberate: it makes the reasoning auditable and prevents a model from quietly changing the request after the fact.

### Proof

A proof is a typed record that connects a question to a specific kind of evidence. Proofs are not a strength ladder; they answer different questions. See [Evidence and trust](08-evidence-and-trust.md) for the full table.

## How an investigation actually runs

The intended loop is:

```text
Import → Map → Ask / explore → Gather evidence
       → Run an experiment → Validate → Update knowledge → Answer
```

1. **Import** the target and preserve its bytes.
2. **Map** the system: functions, strings, imports, call relationships, formats, runtime requirements.
3. **Establish the objective**: a user question or an autonomous goal.
4. **Find missing facts** in existing evidence and in targeted queries.
5. **Run experiments** only when static evidence cannot answer the question.
6. **Validate** the result against execution, a counterexample, or an independent grader.
7. **Save and explain** with citations, artifacts, and explicit gaps.

A good investigation ends with an answer and a list of what remains unknown. A bad investigation ends with a confident paragraph that outruns its evidence.

## Static and runtime are separate by design

Static analysis and runtime observation answer different questions:

- Static analysis can tell you what the instructions mean, what the control-flow graph looks like, and what value reaches a sink under stated assumptions.
- Runtime analysis can tell you what actually happened in one execution, with a process, thread, module, and time identity.
- Neither automatically proves the other. A decompiled string is not an observed output. A successful branch solve is not an accepted input. A matching output is not independent grading.

The runtime store is separate from the static store and links to static anchors only where the evidence supports a join. Runtime observations remain time-scoped: a later code epoch does not retroactively invalidate an earlier observation.

## One reasoning owner

Every investigation has exactly one owner:

- **External**: an outside agent/model owns the reasoning. It calls `harness propose`, `harness run`, `harness read`, and so on. IndagoRev does not invoke another model.
- **Built-in**: IndagoRev's controller owns the loop and calls one configured provider.

Ownership is enforced with a lease. A mutation needs a live owner token and usually the current revision. You can release or transfer ownership, but you cannot have two reasoning owners at once.

This rule exists because two models editing the same investigation produce an audit trail that cannot be interpreted. The GUI can display state in external mode; it does not start a second reasoning model.

## What is “verified”?

Almost nothing is verified in the strong sense. The system distinguishes:

- **Available**: the backend is present.
- **Completed**: the requested operation produced a result.
- **Current**: the result is the latest for its scope.
- **Cited**: a report references an existing evidence record.
- **Checked**: a structured claim was checked against exact native operands.
- **Requirements verified**: every declared question has an exact matching proof kind.
- **Independently graded**: an external evaluator checked the answer.

Only the last one can support a claim of an independently graded solve. Most reports set `verified_solve: false` on purpose. That is not a bug; it is the honest default.

## Safety model in one paragraph

Host execution is not a sandbox. A debugger or instrumentation session can let a target use host resources, spawn children, and touch the network. Contained Linux helpers use namespaces, cgroups, seccomp, and a read-only root; QEMU guests are bounded boot-disk profiles. Windows-native generated helpers fail closed. Parser workers are process-isolated but not hostile-code sandboxes. Use trusted fixtures or a disposable lab VM. WSL is a build/test environment, not a containment boundary.

## Where to go next

- Learn the command surface: [CLI tour](03-cli-tour.md).
- Learn the static backends: [Static analysis](04-static-analysis.md).
- Learn the runtime surface: [Runtime analysis](05-runtime-analysis.md).
- Learn the harness: [Harness and agents](06-harness-and-agents.md).
- Learn the proof boundaries: [Evidence and trust](08-evidence-and-trust.md).
