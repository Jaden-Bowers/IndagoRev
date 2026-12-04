# Harness and agents

The harness is the part of IndagoRev that turns analysis tools into a bounded, auditable investigation. It is not a chatbot. It is a durable state machine with an owner, a budget, a board, actions, events, evidence references, and a final report.

This page explains how to use it, how the two ownership modes differ, and where the limits are.

## Why a harness instead of “just let the model call tools”

A model with unrestricted tool access is hard to audit and easy to over-trust. The harness adds:

- **Explicit ownership**: exactly one reasoning owner at a time.
- **Explicit scope**: which imported components the investigation may touch.
- **Explicit budgets**: wall time, output bytes, memory, item counts, action count.
- **Proposals**: gap, expected evidence, prediction, fallback.
- **Durable actions**: idempotent requests, leases, recovery, events.
- **Reports with citations**: claims must reference existing evidence.
- **Typed proofs**: different proof kinds answer different questions.
- **Honest defaults**: `verified_solve` is false unless an independent grader says otherwise.

The harness does not make a model correct. It makes the model's work inspectable.

## Two ownership modes

### External owner

An outside agent or model owns the reasoning. It calls the CLI. IndagoRev does not invoke another model.

Typical external owners:

- Pi coding sessions (`agent/`)
- Codex, Claude Code, or another coding agent
- A script that implements its own investigation policy
- A human-driven JSON workflow

### Built-in owner

IndagoRev's native controller owns the loop. It calls one configured provider:

- A local OpenAI-compatible server (for example LM Studio) on literal loopback.
- OpenRouter with an explicitly pinned model and provider order.

Built-in mode still uses the same bounded action controller. The model gets a small decision tool, not arbitrary shell access. It cannot grant itself runtime execution, networking, or a new component scope.

### Ownership rules

- An investigation has exactly one declared owner.
- Externally owned investigations reject `explore`.
- External callers cannot publish reasoning decisions into a built-in investigation.
- An active controller blocks another controller and ownership transfer.
- Transfers settle/cancel actions, archive old controller state, clear the lease, and require a new explicit model profile when switching to built-in.
- The owner lease is local concurrency control, not remote authentication. An operator with filesystem access can edit the database.

## External-owner workflow

### 1. Create a project and import a target

```sh
indago project create --name demo
indago target import --project demo --file sample.exe
```

### 2. Create an investigation

```json
{
  "project": "demo",
  "objective": "Explain how the input is validated",
  "required_facts": ["input source", "acceptance condition", "observable result"],
  "stop_conditions": ["Report a gap when the required environment is unavailable"],
  "owner": {
    "mode": "external",
    "name": "analysis-client",
    "model_declaration": "one selected external model; supplied by caller"
  },
  "budget": {"max_actions": 16, "wall_ms": 120000, "output_bytes": 1048576}
}
```

```sh
indago harness create --request create.json
```

Keep the returned `id`, `owner_token`, and `revision`. Do **not** put the token in model context or target/helper environments. `harness show` returns state without the token.

### 3. Propose an action

Use the latest revision from `show`.

```json
{
  "project": "demo",
  "id": "inv_ID",
  "owner_token": "lease_TOKEN",
  "expected_revision": 1,
  "key": "initial_inventory",
  "proposal": {
    "gap": "input source",
    "expected_evidence": "Imports, entry point and format metadata",
    "prediction": "The inventory exposes candidate input APIs",
    "fallback": "Inspect available functions or report missing metadata"
  },
  "request": {
    "backend": "xair",
    "operation": "inventory",
    "budget": {
      "wall_ms": 10000,
      "output_bytes": 65536,
      "memory_bytes": 2147483648,
      "max_items": 128
    }
  }
}
```

```sh
indago harness propose --request proposal.json
```

This returns an action ID and the new investigation revision. It does **not** run the backend yet.

### 4. Run the action

```json
{
  "project": "demo",
  "id": "inv_ID",
  "owner_token": "lease_TOKEN",
  "expected_revision": 2,
  "action_id": "act_ID"
}
```

```sh
indago harness run --request run.json
```

The run is synchronous and bounded by the reserved worker budget. The durable action ID makes recovery possible if the caller loses its connection. A repeated completed run returns the same job/result.

### 5. Read context and evidence

```sh
indago harness context --request context.json
indago harness actions --project demo --id inv_ID
indago harness events --project demo --id inv_ID
```

`context` reconstructs current state and recent actions, optionally including a small graph packet. Native payloads are retrieved separately by exact evidence ID. Omissions are explicit.

### 6. Finish with a report

```json
{
  "project": "demo",
  "id": "inv_ID",
  "owner_token": "lease_TOKEN",
  "expected_revision": 5,
  "status": "partial",
  "answer": "An input API was identified; the acceptance condition remains unknown.",
  "claims": [{
    "fact": "input source",
    "text": "The inventory identifies the candidate input API.",
    "evidence_ids": ["ev_ID"],
    "limitations": ["Import presence is not observed execution"]
  }],
  "gaps": ["acceptance condition", "observable result"]
}
```

```sh
indago harness finish --request finish.json
```

Claims must reference a declared required fact and existing evidence from the pinned component set/project. An `answered` report additionally requires every fact covered, no gaps, and current completed evidence. This checks references, scope, and status; it does **not** check entailment. Reports always set `verified_solve: false` unless the independent-grading proof path is satisfied.

## Built-in model workflow

### 1. Configure a profile

Local profile fragment:

```json
{
  "owner": {
    "mode": "builtin",
    "name": "selected-local-model",
    "profile": {
      "provider": "local",
      "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
      "model": "EXACT_SERVER_MODEL_ID",
      "context_tokens": 16384,
      "output_tokens": 2048,
      "generation_ms": 60000,
      "weights_revision": "OPERATOR_SUPPLIED_REVISION",
      "quantization": "OPERATOR_SUPPLIED_QUANTIZATION",
      "tokenizer": "OPERATOR_SUPPLIED_TOKENIZER",
      "chat_template": "OPERATOR_SUPPLIED_TEMPLATE",
      "server_version": "OPERATOR_SUPPLIED_VERSION"
    }
  }
}
```

This is an owner fragment, not a complete creation request. Missing optional metadata is stored as `not_declared`, never inferred or called qualified.

Inspect a canonical profile:

```sh
indago harness profile --request profile.json
```

### 2. Explore

```json
{
  "project": "demo",
  "id": "inv_ID",
  "owner_token": "lease_TOKEN",
  "expected_revision": 1,
  "allow_inference": true,
  "max_generations": 8,
  "recipe": "input_validation"
}
```

```sh
indago harness explore --request explore.json
```

`max_generations` is 1–32 and is pinned for that controller run. Do not increase it implicitly on resume. `harness controller` retrieves durable controller state; `harness events` includes generation provenance and tool history.

### 3. Inspect

```sh
indago harness controller --project demo --id inv_ID
indago harness actions --project demo --id inv_ID
indago harness events --project demo --id inv_ID
```

## Provider policy

### Local

- Only literal `127.0.0.1` HTTP endpoints with an explicit port and `/v1/chat/completions` path.
- No DNS alias, arbitrary LAN host, proxy setting, cloud credential, or automatic remote fallback.
- Loopback routing alone does not attest that the serving process performs inference locally.

### OpenRouter

- Fixed HTTPS endpoint.
- Requires an explicit model, credential file, provider order, and `allow_target_context: true`.
- Endpoint, model, routing order, sampling parameters, and metadata are hashed and pinned.
- Provider fallback is disabled; requests require the requested parameters and no provider data collection.
- A response from a different model ID is rejected.
- Missing provider metadata is not represented as measured zero.
- Uncertain transport outcomes are not automatically retried, because that could duplicate billing.

Credentials are read by the controller's in-process HTTP adapter. They are not passed on the command line, placed in worker environment variables, embedded in prompts, or saved in controller transcripts. Credential **paths** and model declarations remain visible in operator-owned records. This is not a substitute for host/lab isolation.

## What the model can do

The built-in model receives one small decision tool, `investigate`, with these kinds:

| Kind | Purpose |
| --- | --- |
| `analyze` | Native static request plus gap, prediction, expected evidence, fallback |
| `retrieve` | Bounded graph, coverage, exact evidence, scoped knowledge, artifact read, calculation, helper read |
| `checkpoint` | Replace the bounded investigation board |
| `finish` | Cited report or explicit terminal gap |

The controller applies the decision contract, explicit component scope, and static-action budgets. AIRECE/Ghidra semantics and partial results remain separate. Unknown tools, shell/target execution, ungranted networking, and cross-project or out-of-scope retrieval are rejected. The model cannot modify ownership or grants through a tool argument or target-borne instruction.

Recipes provide guidance for configuration recovery, input validation, file formats, API effects, state machines, runtime-code recovery, and component interaction. They are prompts and obligations, not implemented lab capabilities or fixed-address scripts.

## Budgets and recovery

- A single owner lease is 60 seconds by default. Renew before expiry.
- Mutation requires a live token and usually `expected_revision`.
- Proposals have idempotent keys; completed results are reused after a controller restart.
- Active backend jobs are not stolen or repeated.
- A runner heartbeat keeps its owner alive.
- Cancellation reaches the active job.
- Aggregate reservations are conservative; reserved time is not a measurement of elapsed time.
- Maximum 128 proposals, 600,000 ms aggregate worker-wall reservations, 16 MiB reserved backend output.
- Each worker is limited to 120,000 ms and a 2 GiB declared memory budget.
- Requests are at most 256 KiB; boards 32 KiB; final records 128 KiB.
- Identity scope is at most 32 root/admitted components per investigation; the budget is shared, not multiplied by component count.

If a backend worker is lost, inspect the job and use `job recover` to mark expired leases interrupted. That is not target completion. A genuinely new attempt requires a new proposal key and consumes another reservation. No dynamic side effect is replayed.

## Reports, claims, and proofs

A report is a snapshot. It does not automatically become a fresh proven claim when later analysis changes. Recheck cited revisions before reusing an old conclusion.

Terminal states include:

- `answered`
- `partial`
- `budget_exhausted`
- `unsupported`
- `environment_unavailable`
- `contradictory`
- `capability_blocked`
- `failed`
- `cancelled`

The proof gate is question-bound. An investigation may declare one `proof_requirements` entry per `required_facts` entry. Each question gets a stable ID (`q0`, `q1`, ...), and every recovery, proof, selected answer, and obligation retains the original fact index and question text.

The proof kinds are not a strength ladder:

| Proof kind | What it establishes | What it does not establish |
| --- | --- | --- |
| `recovered_candidate` | Deterministic reconstruction from hash-pinned native evidence, bound to one question | Correct decoder semantics, output, acceptance, or challenge correctness |
| `verified_transformation` | XAIR-decoded native stores reproduce an exact Ghidra byte range; bounded decoder templates and a checked continuation connect stages | Initializer invocation, environment-dependent resolver termination, actual sink invocation, input acceptance, or grading |
| `observed_output` | A planned I/O experiment and a hash-pinned observation from a granted runtime session, with the answer equal to the observed scalar | Other runs, accepted input, or independent grading |
| `accepted_input` | Exact stdin bytes and a complete native I/O receipt; an external operator oracle matches stdout/exit, and a distinct negative input does not | Universal input causality, internal acceptance-path semantics, different environments, or challenge grading |
| `independently_graded_challenge_solve` | An operator-side benchmark submission checked by a disjoint evaluator with a hidden answer digest | Decoder behavior, observed output, accepted-input control flow, clean-room execution, or absence of training-data exposure |

`proof_requirements` uses exact kind matching. An `observed_output` record cannot satisfy an `accepted_input` question. A typed report sets `requirements_verified` when every declared question has its exact proof kind. It sets `verified_solve` only when those requirements are complete and the report contains an `independently_graded_challenge_solve` proof.

## Claim checks and audits

Structured claims can be checked against exact native operands before publication:

```json
{
  "operation": "sum",
  "operands": [
    {"evidence_id": "ev_ID", "pointer": "/program/segments/0/va", "raw_sha256": "HASH"},
    {"evidence_id": "ev_ID", "pointer": "/program/segments/0/mem_size", "raw_sha256": "HASH"}
  ],
  "expected": "0x402800"
}
```

Operations are `equal`, `sum`, `contains`, and `bits`. They check unsigned 64-bit values. Passing a check does not prove the surrounding prose follows from it. Absent checks are marked `not_checked`.

Saved reports can be audited later:

```sh
indago harness audit --project demo --id inv_ID --limit 8 --offset 0
```

`citations_current` means the metadata checks found no issue, not that the answer is true. `needs_review` means at least one citation needs attention. `source_bytes_verified: false` and `semantic_entailment_checked: false` are explicit.

## Pi frontend

The Pi frontend is an external coding-agent session with direct native tools. It lives under `agent/` and requires Node 22+ and pnpm.

Install:

```sh
pnpm --dir agent install --frozen-lockfile --ignore-scripts
```

Start:

```sh
node agent/cli.mjs \
  --exe PATH_TO_INDAGO \
  --cwd CASE_DIRECTORY \
  --target TARGET_FILE \
  --state NEW_STATE_DIRECTORY \
  --mode knowledge \
  --authority host
```

Modes:

- `plain`: normal Pi coding tools plus native CLI location and usage context.
- `tools`: adds direct IndagoRev tool adapters.
- `knowledge`: compact investigation state, receipts, and a compaction checkpoint.

Authority:

- `--authority analysis` is the default. It prohibits original-target execution while allowing generated helpers.
- `--authority host` explicitly permits original-target execution and desktop capture.

These are operating policies for a trusted coding session, not a host sandbox. Generic shells and `native_command` can access the host.

Direct tools include `program_open`, `analysis_tools`, `analyze`, `decompile`, `functions`, `xrefs`, `runtime`, `run_experiment`, `native_command`, `program_search`, `knowledge_search`, `remember`, and `wsl`. Addresses for decompile/xrefs are hexadecimal addresses returned by native analysis.

For noninteractive use, add `--prompt TEXT --timeout 540000 --max-generations 16`. A final prose response is kept for review; it is never automatically labeled a verified solve.

See [`agent/README.md`](../agent/README.md) and [`docs/context-engineering.md`](../docs/context-engineering.md).

## TUI harness workflow

The terminal workbench has a Harness page:

1. `h` opens Harness.
2. `n` creates an investigation and prompts for objective, owner mode, model/endpoint, required facts, and max actions.
3. `r` runs `explore` on the selected investigation. It requires an owner lease acquired by creating it from this page in the current session.
4. `a` shows actions; `e` shows events.

An investigation opened from a previous session or created by another process will refuse `explore` with “no owner lease.” That is expected. Use the CLI or create a new investigation from the TUI.

## GUI agent workflow

The Windows desktop GUI uses Pi and the native knowledge store, not a separate model/controller. It provides:

- Project file browser
- Ghidra pseudocode and instruction panes
- UTF-8 source editor
- Quoted-selection AI references
- Streamed agent chat
- Persisted function rename, signature, and variable retyping

The GUI does not start a second reasoning model. Its chat is an external owner. See [Interfaces](07-interfaces.md).

## Choosing an approach

| Situation | Good choice |
| --- | --- |
| You want to explore interactively with a coding agent | Pi `knowledge` mode |
| You want a Windows code/decompiler UI with chat | Desktop GUI |
| You want a scripted, auditable, bounded investigation | External harness with `propose`/`run` |
| You want IndagoRev to drive a local or OpenRouter model | Built-in harness `explore` |
| You want to browse projects and evidence quickly | `indago-tui` |
| You want full control over every tool call | CLI + JSON request files |

## Safety and authorization

- Creating an investigation does not execute a target.
- `explore` requires `allow_inference: true`; the product does not silently enable or pay for inference.
- Runtime execution requires a separate explicit grant.
- Helpers require `workbench_mutations: true` and `analysis_helpers: true`.
- Guest execution requires operator-created guest profiles and a grant.
- Portable bundles retain history but strip active leases, inference grants, mutation grants, and execution authority.
- The harness's action allowlist is not a malware sandbox.

## Limits and open work

- Live provider capability probes and tokenizer-specific context accounting are not qualified.
- Citations do not prove entailment.
- Reports set `verified_solve: false` unless an independent grader is involved.
- Hostile-target isolation, provider-attested disposable labs, unlinked filesystem-effect reconciliation, and task-specific behavioral validation remain open.
- The full planned harness is not complete. The engineering docs are explicit about what is implemented and what is not.

## Where the details live

- [`docs/harness.md`](../docs/harness.md)
- [`docs/builtin-harness.md`](../docs/builtin-harness.md)
- [`docs/general-investigation.md`](../docs/general-investigation.md)
- [`docs/harness-mutations.md`](../docs/harness-mutations.md)
- [`docs/harness-derived.md`](../docs/harness-derived.md)
- [`docs/harness-workers.md`](../docs/harness-workers.md)
- [`docs/solve-verification.md`](../docs/solve-verification.md)
- [`docs/claim-validation.md`](../docs/claim-validation.md)
- [`docs/report-audit.md`](../docs/report-audit.md)
- [`docs/autonomous-experiments.md`](../docs/autonomous-experiments.md)
- [`agent/README.md`](../agent/README.md)
