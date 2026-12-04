# Runtime analysis

Runtime analysis is how IndagoRev answers questions that static evidence cannot: what a real process does, what bytes are actually executed, what an API receives, what a comparison observes, and what input produces a particular result.

It is also the most dangerous part of the system. Read the safety section first.

## Safety first

- **Host execution is not sandboxed.** A launched target can use host resources, spawn children, and touch the network.
- **Only run trusted fixtures on your workstation.** For untrusted binaries, use a disposable lab VM or a dedicated analysis host.
- **WSL is not a containment boundary.** It is a build/test environment.
- **Attach requires OS permission.** Linux Yama/container policy can deny it; protected Windows processes are out of scope.
- **The contained helper profile is not a malware sandbox.** It is a bounded local helper environment for generated code.
- **QEMU guests are a narrow boot-disk profile**, not a general OS provisioning or isolation system.
- **Parser workers are process-isolated, not hostile-code sandboxes.**

The runtime CLI is available to an explicitly authorized operator. The harness's restricted action dispatcher does not restrict direct CLI access, and it does not provide OS containment.

## Two runtime families

IndagoRev has two different runtime workflows with different lifetimes and cleanup policies:

1. **Direct sessions**: launch or attach, inspect, step, capture, trace, detach or terminate.
2. **Bounded experiments**: the harness or operator grants a specific target and engine, runs a bounded experiment, collects receipts, and cleans up.

Do not interchange their lifetime assumptions. A direct session is something you are driving. An autonomous experiment is something the harness owns.

## Direct debugger sessions

### Launch or attach

```sh
indago runtime launch --project demo --file sample.exe
indago runtime attach --project demo --pid 1234
```

`launch` returns a session ID such as `run_...` and stops before normal execution: Windows at its initial loader breakpoint, Linux at the initial exec event. `attach` stops an existing process.

The original executable path is used, not the hashed content-store copy. Launch imports and verifies the file hash, but this does not eliminate filesystem races or prove that every subsequently mapped byte matches the file.

### Inspect and control

```sh
indago runtime modules --project demo --session run_ID
indago runtime threads --project demo --session run_ID
indago runtime status --project demo --session run_ID
indago runtime registers --project demo --session run_ID
indago runtime memory --project demo --session run_ID --address 0x140001000 --size 64
```

Windows may first stop at the loader's initial breakpoint. Inspect the event and continue again to reach your breakpoint. Other exceptions and signals are retained, not silently swallowed.

`continue` returns immediately by default. Use `--wait true` to wait within the deadline; if the deadline expires, the runtime attempts to pause the target.

### Breakpoints

```sh
indago runtime breakpoint --project demo --session run_ID --static-address 0x140001000
indago runtime breakpoints --project demo --session run_ID
indago runtime remove-breakpoint --project demo --session run_ID --request breakpoint.json
```

Address selectors:

| Selector | Meaning |
| --- | --- |
| `--address` | Literal runtime virtual address |
| `--static-address` | Original image VA, relocated through a loaded module |
| `--rva` | Offset from the loaded module base |
| `--function fn_ID` | Existing shared static function identity |
| `--artifact SHA` | Disambiguate a module instance by artifact |
| `--module mod_ID` | Disambiguate a module instance by ID |

Without an explicit artifact, a launched session defaults to its imported image. An ambiguous module returns an error. Deferred module breakpoints are supported.

Software breakpoints default to **one-shot**; `one_shot:false` requests persistence through the native debugger. Detach restores remaining breakpoints and lets the process continue. `terminate` explicitly kills only the debugged process. Neither operation promises to terminate independently spawned children.

The default session lifetime is 30 minutes, configurable with `--lifetime-ms` up to 24 hours. Expiration attempts a clean detach, not a kill.

### Step and trace

```sh
indago runtime step --project demo --session run_ID
indago runtime step-over --project demo --session run_ID
indago runtime step-out --project demo --session run_ID
indago runtime trace --project demo --session run_ID --max-steps 128 --timeout-ms 5000
```

Tracing single-steps a selected thread. Linux uses GDB's all-stop scheduling; Windows uses DbgEng's native scheduling. It changes scheduling and may block on synchronization or system calls. This is not high-throughput tracing, record/replay, or whole-process taint.

Limits:

- Default trace: 128 steps.
- Maximum trace: 10,000 instruction steps.
- Maximum command deadline: 60 seconds.
- Trace output: at most 256 observation IDs per response; page the rest.
- `runtime cancel` interrupts an active bounded trace; it is not a process kill. Use `pause` to stop ordinary continued execution.

### Stack, crash, watchpoints, processes

```sh
indago runtime stack --project demo --session run_ID
indago runtime crash --project demo --session run_ID
indago runtime watchpoint --project demo --session run_ID --request watch.json
indago runtime processes --project demo --session run_ID
indago runtime select-process --project demo --session run_ID --request process.json
```

Watchpoints and process selection use native debugger expressions and identities. Child following is opt-in. PID-only parent observations outside the debug session are not invented identities.

### Detach or terminate

```sh
indago runtime detach --project demo --session run_ID
indago runtime terminate --project demo --session run_ID
```

Use `detach` when you want the target to keep running. Use `terminate` when you want it gone. Inspect receipts if an operation was interrupted; do not blindly retry a state-changing command after a client timeout.

## Captures and symbolic work

A capture records general-purpose registers, flags, 64 bytes at the stopped PC, and explicitly selected memory ranges. SIMD/FPU registers are not captured.

```sh
indago runtime capture --project demo --session run_ID --request capture.json
```

Example request:

```json
{
  "memory": [
    {"address": "0x000000000020f000", "size": 1024}
  ]
}
```

Then ask a symbolic question seeded by the capture:

```sh
indago runtime symbolic --project demo --session run_ID \
  --observation obs_ID --mode solve_branch --request symbolic.json
```

Example request:

```json
{
  "symbolic_registers": ["rcx"],
  "symbolic_memory": [],
  "timeout_ms": 1000
}
```

Or symbolize captured memory:

```json
{
  "symbolic_memory": [{"address": "0x000000000020f000", "size": 1}]
}
```

Every symbolic byte must exist in the referenced capture. Register names must match the native inputs to the lifted block. Windows x64 arguments often start in `rcx`; Linux x64 in `rdi`; x86 arguments commonly reside on the stack. These are caller-selected assumptions, not automatic calling-convention guesses.

Modes are `solve_branch`, `path_condition`, `symbolic_slice`, `taint`, and `source_to_sink`. They are deliberately block-local:

- Branch checks explore both polarities of the native block condition. Models are solved under that specific polarity; they are not replayed automatically.
- Path conditions and slices expose the block's native expression dependencies, not a reconstructed full execution path.
- Taint exposes native labels on outputs and the branch condition.
- `source_to_sink` additionally requires symbolic inputs and a `sink` output register.

Uncaptured memory, external calls, TLS, opaque instructions, and missing vector state can make results partial. A SAT result is not a reachability proof from process entry. Derived results do not modify the live process and remain usable after detach because they depend on persisted captures.

### Validate a witness

`runtime validate-witness` explicitly applies a stored SAT model to the still-stopped captured state and single-steps toward the predicted destination. It changes inputs and advances the target. It is a bounded current-state oracle, not record/replay or proof of reachability from entry. Register/code/captured-memory changes reject stale requests.

## Instrumentation

Instrumentation is separate from debugger control.

### DynamoRIO

```sh
indago runtime instrument --project demo --file sample.exe --backend dynamorio --max-events 1024 --timeout-ms 5000
indago runtime status --project demo --session run_ID
indago runtime observations --project demo --session run_ID --kind instrumentation_block --limit 100
indago runtime cancel --project demo --session run_ID
```

The collector observes executed main-image basic-block entries, including repeated entries, native thread IDs, runtime PCs, RVAs, and decoded block size. It does not mistake translated-but-unexecuted blocks for execution.

Limits: 1–10,000 block events, 1–60,000 ms run duration, 4 MiB ingested event file, 64 KiB helper output. Reaching the event cap stops collection but lets the target run until exit or the time limit. A normal exit does not make a capped collection complete.

### Frida recipes

```sh
indago runtime recipes
indago runtime instrument --project demo --file trusted.exe --backend frida --recipe io --max-events 256 --timeout-ms 5000
indago runtime instrument --project demo --backend frida --pid 1234 --recipe network
indago runtime observations --project demo --session run_ID --kind api_enter
indago runtime cancel --project demo --session run_ID
```

Recipes:

| Recipe | What it observes |
| --- | --- |
| `modules` | Module and thread lifetime callbacks |
| `io` | Selected file/read/write/close/connect/send/recv exports, correlated entry/return, arguments, returns, error state, bounded buffer excerpts |
| `code` | VirtualAlloc/VirtualProtect or mmap/mprotect hooks; captures at most 4096 bytes after executable allocation/protection |
| `input` | Completed synchronous stdin reads, bounded memcpy/memmove propagation, and memcmp comparisons |
| `config` | Configuration-related API observations |
| `network` | Socket creation/accept/bind/listen/connect/send/receive/shutdown/close observations |
| `managed` | Bounded Mono runtime invoke/compile observations where accessor exports exist |

All recipes preserve original Frida JSON envelopes and producer sequence/clock, plus collector order/time. Limits: 10,000 events, 60 seconds, 4 MiB raw events, 64-byte I/O excerpts. Unavailable hooks, dropped/capped output, read failures, and timeouts are explicit.

Frida hooks alter code and timing. Observer cost is not calibrated. This is selected user-space telemetry, not universal syscall/network capture, child-process following, full write tracking, or lossless replay.

### Network observations

```sh
indago runtime instrument --project demo --file TRUSTED_FIXTURE --backend frida --recipe network --max-events 512 --timeout-ms 3000
indago runtime network --project demo --session run_ID --from 0 --limit 32
indago runtime identities --project demo --session run_ID --kind socket
indago runtime identities --project demo --session run_ID --kind api_call --id CALL_ID
```

Socket identities are collection-local and scoped to the runtime session. Seeing a numeric handle does not prove it names a valid socket. A successful connect return means the API returned success, not proof of a TCP handshake or remote behavior. Send/receive byte counts are not delivery proof. This is not packet capture or complete connection identity.

## Runtime feedback and reanalysis

Captured code can be reanalyzed statically:

```sh
indago runtime reanalyze --project demo --session run_ID --observation obs_ID --backend both
indago runtime identities --project demo --session run_ID --kind epoch
indago runtime lineage --project demo --session run_ID --artifact SHA256
```

Reanalysis persists the raw bytes and creates an explicitly synthetic ELF analysis container with a single RX segment at the observed address. Only that contiguous captured range is mapped. Headers and entry selection are labeled synthesized. It is not a runnable unpacked image.

`runtime feedback` can also publish observed control flow and import observed modules into the static index:

```sh
indago runtime feedback --project demo --session run_ID --observation obs_ID --backend xair
```

Transfer attempts are insufficient: the collector must observe the matching target block entry on the same thread. Module imports become normal project targets, so select the target/artifact explicitly when analyzing a different image afterward.

## Bounded I/O experiments

`runtime io-run` executes an explicitly trusted PE or ELF with exact stdin, captures stdout/stderr, and persists an `io_result`. It is an operator-side action, not a new model execution capability.

```json
{
  "operation": "io-run",
  "project": "demo",
  "file": "C:/fixtures/benign.exe",
  "artifact": "<64 lowercase hex characters>",
  "input_hex": "4f50454e",
  "trusted_target_ack": true,
  "timeout_ms": 5000,
  "max_output_bytes": 4096,
  "acceptance_oracle": "C:/operator/io-oracle.json"
}
```

It stages a hash-checked single executable in a fresh working directory. It does not provision dependencies or target systems, and it does **not** provide isolation.

The optional acceptance oracle must be outside the model workspace and present before execution. Without an oracle, the receipt can support observed output, never acceptance. Acceptance is scoped to the declared exact I/O contract and contrasting run; it is not independent challenge grading.

Limits: 64 MiB executable, 16 KiB stdin, 64 KiB per output stream, 60 seconds total child-execution budget, and a 20 GiB storage floor. Timeout, cancellation, truncation, still-open inherited output pipes, or changed staged inputs produce incomplete receipts that cannot prove output or acceptance.

## Bounded autonomous experiments

The harness can run experiments only when the investigation was created with an explicit grant:

```json
{
  "runtime_execution": {
    "trusted_host_execution": true,
    "targets": [{"target_id": "tgt_ID", "file": "/absolute/original/fixture"}],
    "engines": ["io", "debugger", "frida", "dynamorio", "rr"]
  }
}
```

Only grant the engines and original artifacts you intend to execute. The original file is canonicalized and hash-checked at creation and dispatch. Derived artifacts do not acquire execution authority. Portable imports remove the grant. Arbitrary PIDs, executable paths, debugger commands, and instrumentation scripts are not model inputs.

An experiment can include up to two distinct cases, literal argv, bounded stdin, plain-named files, and explicit environment entries. Each case gets an owned working directory. A prediction and contrasting case are part of the point; an experiment without a prediction is just a run.

Limits and behavior vary by engine. See [`docs/autonomous-experiments.md`](../docs/autonomous-experiments.md) for the exact grants, engine-specific steps, companion readiness, reconciliation, and cleanup policy.

## QEMU guests

QEMU integration is deliberately narrow:

- Linux/WSL host
- QEMU 10.2-compatible `pc-i440fx-10.2`
- x86 raw boot disk
- 32 MiB guest RAM
- one qemu64 CPU
- no NIC
- images capped at 16 MiB in the boot-disk profile

```sh
indago guest create --request profile.json
indago guest run --request experiment.json
indago guest reset --request cold-reset.json
indago guest list
indago guest show --request run-id.json
indago guest cancel --request run-id.json
indago guest reconcile --request run-id.json
indago guest export --request export.json
indago guest prune --request run-id.json
```

Experiments support bounded `observe`, `pause`, `resume`, `warm_reset`, `snapshot`, `restore`, and `registers` actions. Each run starts a new process with a fresh disposable qcow2 overlay backed by the hash-pinned raw disk, then stops. This is not a general desktop VM or OS provisioning system.

A trusted `tcg` profile can record and replay with fixed `icount` and a `blkreplay` disk wrapper. Replay is observation-only.

## rr and record/replay

rr has a source-built Linux payload and bounded record/replay code paths, but it is not a shipped, fully qualified CLI capability in every build. Do not count it as universally available. Check `capabilities` and the runtime docs for the exact build.

## Runtime limits worth remembering

| Area | Limit |
| --- | --- |
| Runtime request | 64 KiB |
| Runtime response | 2 MiB |
| Memory read/capture | 64 KiB per read, at most 16 capture ranges |
| Trace | default 128, max 10,000 steps, 60-second deadline |
| Trace observation IDs | at most 256 per response; page the rest |
| Symbolic | at most 64 captured instruction bytes / 32 instructions, 256 symbolic memory bytes, 16 symbolic register names, 64 MiB analysis budget, 10-second wall deadline, 1 MiB result |
| Session lifetime | default 30 minutes, max 24 hours |
| I/O experiment | 64 MiB executable, 16 KiB stdin, 64 KiB per stream, 60 seconds |
| Guest profile | 16 MiB image, 32 MiB guest RAM, 20-second worker |

## What runtime analysis does not prove

- That a branch is reachable from entry.
- That an input is universally accepted.
- That an observed output is the only possible output.
- That a socket return means a remote peer received data.
- That a captured code region is a complete or runnable image.
- That a guest boot proves the behavior of a full OS.
- That a helper's agreement with a target is universal equivalence.
- That a run is clean because no event was observed; missing telemetry is not absence.

Those distinctions are the difference between a useful observation and an overclaim. See [Evidence and trust](08-evidence-and-trust.md).

## Where the details live

- [`docs/runtime-stage.md`](../docs/runtime-stage.md)
- [`docs/runtime-engines.md`](../docs/runtime-engines.md)
- [`docs/runtime-feedback.md`](../docs/runtime-feedback.md)
- [`docs/runtime-workbench-progress.md`](../docs/runtime-workbench-progress.md)
- [`docs/analysis-depth.md`](../docs/analysis-depth.md)
- [`docs/autonomous-experiments.md`](../docs/autonomous-experiments.md)
- [`docs/input-solving-and-runtime-recovery.md`](../docs/input-solving-and-runtime-recovery.md)
- [`docs/qemu-guests.md`](../docs/qemu-guests.md)
- [`docs/network-evidence.md`](../docs/network-evidence.md)
