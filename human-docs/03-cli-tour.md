# CLI tour

The CLI is the primary interface and the stable boundary used by the terminal workbench, the desktop GUI, the Pi frontend, and the harness. It prints JSON. That is intentional: the CLI is meant to be scripted and consumed by tools, not parsed from English.

Run `indago help` or `indago --help` for the built-in command summary.

## Command families

| Family | Purpose | Main commands |
| --- | --- | --- |
| Project | Create and inspect projects | `project create`, `project show` |
| Target | Import and route artifacts | `target import`, `target route` |
| Analysis | Run a named profile or one backend operation | `analyze`, `query`, `action run/submit` |
| Jobs | Track asynchronous work | `job list/show/cancel/recover/events` |
| Results | Browse functions and evidence | `functions`, `function show`, `evidence list/show` |
| Index | Query normalized entities, relations, claims | `index entities/relations/claims/revisions/compare/rebuild` |
| Harness | Bounded investigation state machine | `harness create/show/scope/read/propose/run/actions/context/finish/...` |
| Runtime | Debug, instrument, capture, experiment | `runtime launch/attach/breakpoint/continue/capture/trace/instrument/...` |
| Knowledge | Persistent behaviors, hypotheses, products | `knowledge put/show/list/refresh/impact` |
| Workbench | Graphs, coverage, recognition, transforms, validators, batches, bundles | `graph`, `coverage`, `recognize`, `transform`, `validate`, `batch`, `bundle`, `retention` |
| System | Declare a multi-component target system | `system create/show/list/preflight` |
| Guest | Bounded QEMU guest experiments | `guest create/run/reset/list/show/cancel/reconcile/export/prune` |
| Evaluation | Operator-side benchmark and capability records | `evaluation matrix/record/compare/recipe/show`, `benchmark ...` |
| Introspection | Capabilities and contracts | `version`, `capabilities`, `schema show` |

## Global conventions

- `--workspace DIR` selects the workspace. Default: `.indago`.
- Most commands need `--project NAME`.
- `--request FILE` passes a JSON request object. Request files are limited to 1 MiB.
- `--offset` / `--limit` page results where supported. Follow `next_offset` or `next_cursor`.
- Output is JSON. Exit codes are:

| Code | Meaning |
| --- | --- |
| `0` | Completed |
| `1` | Failed |
| `2` | Invalid request |
| `3` | Partial, blocked, budget exhausted, or waiting for a job |
| `130` | Cancelled |

`partial` is a real outcome, not a warning to ignore. It usually means a backend hit a bound, an input was missing, or a semantic case was unsupported.

## Projects and targets

```sh
indago project create --name demo
indago project show --project demo

indago target import --project demo --file sample.exe
indago target route --project demo --id tgt_ID
```

`target route` performs a bounded signature probe and suggests a parser family. It is a route, not proof of format or safety.

## Analysis

### The default profile

```sh
indago analyze --project demo
indago analyze --project demo --profile fast
indago analyze --project demo --profile balanced
indago analyze --project demo --profile exhaustive
```

The default profile runs a useful static baseline. Optional engines are not silently invented; if they are missing, their steps report unavailable or partial results.

### One operation

```sh
indago query --project demo --backend xair --operation inventory
indago query --project demo --backend xair --operation cfg
indago query --project demo --backend airece --operation functions
indago query --project demo --backend ghidra --operation decompile --address 0x140001000
indago query --project demo --backend sym --operation solve_branch --address 0x140001000
```

Backend-specific operations are listed in [Static analysis](04-static-analysis.md).

### Explicit action requests

Use `action run` for a synchronous request and `action submit` for a background worker.

```json
{
  "schema": "indago.action.v1",
  "project": "demo",
  "backend": "ghidra",
  "operation": "functions",
  "budget": {
    "wall_ms": 120000,
    "output_bytes": 2097152,
    "memory_bytes": 2147483648,
    "max_items": 2048
  },
  "arguments": {}
}
```

```sh
indago action run --request action.json
indago action submit --request action.json
```

Optional fields include `target_id` to select an import, `artifact_sha256` to reject a stale target, `address`, `view`, and `idempotency_key`. Repeating the same normalized request with the same key returns the same job/result; reusing a key for different input is rejected.

## Jobs

```sh
indago job list --project demo
indago job show --project demo --id job_ID
indago job events --project demo --id job_ID
indago job cancel --project demo --id job_ID
indago job recover --project demo
```

`job recover` fences expired running jobs as interrupted. It does **not** rerun the analysis. Submit a new request if you want a new attempt.

## Functions and evidence

```sh
indago functions --project demo
indago function show --project demo --id fn_ID

indago evidence list --project demo
indago evidence show --project demo --id ev_ID
```

`function show` returns independent backend views and attributed claims linked by artifact/address. It does not pretend the views are the same IR.

## Index queries

```sh
indago index entities --project demo --kind function
indago index entities --project demo --kind string --search configuration
indago index entities --project demo --kind constant
indago index entities --project demo --address 0x140001000

indago index relations --project demo --kind call
indago index relations --project demo --source ent_ID
indago index claims --project demo --subject ent_ID
indago index compare --project demo --anchor loc_ID
indago index revisions --project demo --history true
```

The index is a discovery layer over native evidence. It does not manufacture a unified semantic IR. `compare` shows disagreement without deciding which backend is right.

If you upgrade from an older workspace, `index rebuild --project demo` backfills derived indexes from existing evidence. It verifies raw hashes and does not delete evidence.

## Harness

The harness is a durable investigation state machine. Almost every subcommand takes `--request FILE`.

```sh
indago harness capabilities
indago harness create --request create.json
indago harness show --project demo --id inv_ID
indago harness scope --project demo --id inv_ID

indago harness propose --request proposal.json
indago harness run --request run.json
indago harness actions --project demo --id inv_ID
indago harness context --request context.json

indago harness finish --request finish.json
indago harness audit --project demo --id inv_ID
```

Built-in model mode adds:

```sh
indago harness profile --request profile.json
indago harness explore --request explore.json
indago harness controller --project demo --id inv_ID
```

The full workflow, JSON shapes, ownership rules, and proof gates are in [Harness and agents](06-harness-and-agents.md).

## Runtime

Runtime commands require an explicit `runtime launch` or `runtime attach`. Importing, indexing, decompiling, and symbolic analysis do not execute the target.

```sh
indago runtime launch --project demo --file sample.exe
indago runtime modules --project demo --session run_ID
indago runtime breakpoint --project demo --session run_ID --static-address 0x140001000
indago runtime continue --project demo --session run_ID --wait true
indago runtime registers --project demo --session run_ID
indago runtime capture --project demo --session run_ID
indago runtime trace --project demo --session run_ID --max-steps 128 --timeout-ms 5000
indago runtime detach --project demo --session run_ID
```

Instrumentation is a separate workflow:

```sh
indago runtime instrument --project demo --file sample.exe --backend frida --recipe io --max-events 256
indago runtime instrument --project demo --file sample.exe --backend dynamorio --max-events 1024
indago runtime status --project demo --session run_ID
indago runtime observations --project demo --session run_ID --kind code_capture
indago runtime cancel --project demo --session run_ID
```

See [Runtime analysis](05-runtime-analysis.md) for the safety rules and the full surface.

## Knowledge, graphs, coverage

```sh
indago knowledge put --project demo --request knowledge.json
indago knowledge show --project demo --id kn_ID
indago knowledge list --project demo --kind hypothesis
indago knowledge impact --project demo --request impact.json

indago graph search --project demo --request graph.json
indago graph neighborhood --project demo --request graph.json
indago graph packet --project demo --request graph.json

indago coverage report --project demo
indago coverage report --project demo --artifact ARTIFACT_SHA256
```

`coverage report` reports discovery counts, unresolved endpoints, incomplete jobs, and semantic gaps. It is a lower bound, not a completeness certificate.

## Transforms, validators, batches, bundles

```sh
indago recognize scan --project demo --request recognize.json
indago transform run --project demo --request transform.json
indago validate compare --project demo --request validate.json
indago validate transform --project demo --request validate.json

indago batch create --request batch.json
indago batch run --request batch.json
indago batch show --request batch.json
indago batch cancel --request batch.json
indago batch events --request batch.json

indago bundle export --request export.json
indago bundle import --request import.json
indago retention plan --request retention.json
indago retention quarantine --request retention.json
```

Transforms are built-in (`slice`, repeating-key `xor`, strict `hex_decode`, canonical padded `base64_decode`, container-member extraction). They do not execute arbitrary target code. Validators check exact byte equality or a built-in transformation; a passing validator is a finite check, not a semantic proof.

Bundles are portable project snapshots. They contain project-scoped SQL records, immutable targets/evidence, knowledge history, runtime observations, and referenced raw telemetry inside the workspace. They do not include live processes, VM images, or saved Ghidra Programs. Import never merges into an existing workspace.

## System declarations and guests

```sh
indago system create --request system.json
indago system show --project demo --id kn_ID
indago system list --project demo
indago system preflight --project demo --id kn_ID
```

A system declaration pins components, launch order, environment references, requirements, isolation policy, network policy, reset policy, and limits. It is a declaration, not a provisioned lab. Preflight always reports `ready_for_execution: false` until a real lab provider and attestation exist.

```sh
indago guest create --request profile.json
indago guest run --request experiment.json
indago guest reset --request reset.json
indago guest list
indago guest show --request run.json
indago guest cancel --request run.json
```

QEMU guests are a deliberately narrow Linux/WSL profile: a raw x86 boot disk, `pc-i440fx-10.2`, 32 MiB guest RAM, one CPU, no NIC, and a 16 MiB image cap. They are bounded experiments, not a general OS provisioning system.

## Introspection

```sh
indago version
indago capabilities
indago schema show --name action
indago schema show --name result
indago schema show --name evidence
indago workbench capabilities
```

`capabilities` is the first thing to check when a command behaves differently from a guide. It reports the executable you actually ran, not the documentation you read.

## Scripting patterns

### Keep JSON clean

Use a JSON tool to select fields instead of relying on line order:

```sh
indago capabilities | jq '.backends'
indago functions --project demo | jq '.functions[] | {id, name, address}'
```

### Page deliberately

```sh
indago evidence list --project demo --offset 0 --limit 50
# use next_offset from the response
```

### Prefer request files for complex operations

Command-line options are convenient for simple queries. For harness, runtime, knowledge, batch, bundle, and system operations, a JSON request file is clearer and avoids shell quoting problems.

### Treat exit 3 as “read the result”

A partial result may still contain useful evidence. Do not throw it away; inspect `status`, `partial`, `diagnostic`, and the available records.

## What the CLI does not do

- It does not expand archives during `target import`.
- It does not execute a target during static analysis.
- It does not guarantee that an optional backend is present.
- It does not make a model's prose true because it has citations.
- It does not sandbox host execution.
- It does not implement protobuf or gRPC; JSON is the implemented transport.
