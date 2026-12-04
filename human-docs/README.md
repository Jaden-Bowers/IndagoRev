# IndagoRev Human Handbook

This directory is the human-oriented guide to IndagoRev. The existing [`docs/`](../docs) directory is an engineering record: implementation contracts, dated verification logs, and design notes written for maintainers and agents. It is accurate but dense, and some pages describe earlier states of the project. This handbook is the on-ramp: it explains what the system is for, how the pieces fit together, and how to use it without needing to read the whole engineering archive first.

> **Development software.** IndagoRev is not a finished product. Host target execution is **not sandboxed**. Only run trusted fixtures on your workstation, or use a disposable lab VM for anything you do not trust. The contained helper and QEMU guest profiles are limited tools, not general malware sandboxes.

## What IndagoRev is

IndagoRev is a native C17/C++20 reverse-engineering workbench for x86/x64 PE and ELF files. It combines:

- **Static analysis** through XAIR, XAIR_CFG, AIRECE, XAIR_SYM/Z3, and optional Ghidra, ILSpy, LIEF, capa, FLOSS, and TShark adapters.
- **Explicit runtime analysis** through DbgEng (Windows), GDB/MI (Linux), DynamoRIO, Frida, bounded I/O experiments, and selected QEMU guests.
- **Persistent evidence**: every analysis result is stored immutably and linked to an artifact hash, revision, producer, and job.
- **An investigation harness** that lets one model — either built into IndagoRev or supplied by an external coding agent — propose bounded actions, read evidence, run experiments, and produce cited reports.
- **Several interfaces**: a JSON-emitting CLI, an ncurses terminal workbench (`indago-tui`), an optional Windows desktop GUI, and a Pi coding-agent frontend.

The central idea is simple: **the model reasons; the native tools do the precise work; evidence is kept separate from claims.** A recovered string, a decompiled function, or a successful branch solve is evidence. It is not automatically a verified answer.

## Start here

| If you want to… | Read |
| --- | --- |
| Build it and run a first analysis | [Getting started](01-getting-started.md) |
| Understand the vocabulary and architecture | [Mental model](02-mental-model.md) |
| Learn the CLI by example | [CLI tour](03-cli-tour.md) |
| Understand static backends and results | [Static analysis](04-static-analysis.md) |
| Debug, trace, or instrument a trusted target | [Runtime analysis](05-runtime-analysis.md) |
| Use the investigation harness or an AI agent | [Harness and agents](06-harness-and-agents.md) |
| Choose between the CLI, TUI, GUI, and Pi | [Interfaces](07-interfaces.md) |
| Understand what “verified” actually means | [Evidence and trust](08-evidence-and-trust.md) |
| Build optional engines, run tests, or fix problems | [Building, testing, troubleshooting](09-building-testing-troubleshooting.md) |
| See what works today and what does not | [Project status and roadmap](10-project-status-and-roadmap.md) |
| Look up a term | [Glossary](11-glossary.md) |

If you only have five minutes, read [Getting started](01-getting-started.md) and [Evidence and trust](08-evidence-and-trust.md). Those two pages prevent most confusion.

## The 60-second mental model

```text
file on disk
    │
    ▼
target import ──► immutable SHA-256 artifact in the project store
    │
    ▼
analysis job ──► backend runs out of process
    │
    ▼
evidence ──► raw result, status, producer, revision, hashes
    │
    ├──► normalized index: functions, strings, constants, relations, claims
    ├──► knowledge records: hypotheses, behaviors, products, validations
    └──► investigation: proposals, actions, reports, proofs
    │
    ▼
answer + citations + explicit gaps
```

A **project** owns targets, evidence, jobs, knowledge, runtime sessions, and investigations. A **workspace** is the directory that holds one or more projects (`.indago` by default). A **backend** is a producer such as `xair`, `ghidra`, or `runtime`. A **revision** is an immutable snapshot of analysis state. A **claim** is something a producer or a model says; it is not the same thing as a proof.

Each investigation has **one active reasoning owner**:

- **Built-in**: one pinned local or OpenRouter model runs inside IndagoRev's controller.
- **External**: a model in Pi, Codex, Claude Code, or another harness calls the CLI and owns the reasoning.

The two modes are mutually exclusive. The harness does not secretly start a second model, and an external agent does not get a second reasoning channel through the GUI.

## Status at a glance

| Area | State |
| --- | --- |
| Native CLI and project/evidence store | Implemented and tested on Windows and Linux |
| XAIR/AIRECE/CFG/SYM + Z3 | Linked into the native executable |
| Ghidra, ILSpy, LIEF, capa/FLOSS, TShark | Optional staged engines; availability depends on the build |
| DbgEng / GDB debugger sessions | Implemented with bounded, explicit execution |
| DynamoRIO / Frida instrumentation | Implemented with bounded recipes and event limits |
| Symbolic execution from captures | Implemented, block-local and conservative |
| Bounded helpers, experiments, QEMU guests | Implemented with explicit grants and limits |
| Built-in and external harness | Implemented; live model quality is not qualified |
| Terminal workbench | Implemented when ncursesw is available |
| Windows desktop GUI | Implemented as an early pair-reversing workbench |
| Pi frontend | Implemented; requires Node and pinned packages |
| Full FLARE-On / hostile-target autonomy | **Not achieved**; open research and qualification work |
| Hostile-code containment | **Not provided** by host execution |

The current capability contract is maintained in [`docs/current-capabilities.md`](../docs/current-capabilities.md). When this handbook and the engineering docs disagree, the engineering contract wins; then report the mismatch so the handbook can be fixed.

## How to read the engineering docs

- [`docs/current-capabilities.md`](../docs/current-capabilities.md) is the current status entry point.
- [`docs/architecture.md`](../docs/architecture.md), [`docs/static-stage.md`](../docs/static-stage.md), [`docs/runtime-stage.md`](../docs/runtime-stage.md), and [`docs/harness.md`](../docs/harness.md) describe the main subsystems.
- Pages with dates in the name, or sections labelled “historical”, are records of a particular increment. They are useful provenance, not a current inventory.
- The [development plan](../kb/IndagoRev_Final_Development_Plan.md) is the long-range design document. It is broader than the current implementation.

## Conventions used in this handbook

- `indago` means the built executable. On Linux that is usually `./out/native-Linux/indago`; on Windows, `.\out\native-Windows\Release\indago.exe`.
- `--workspace .indago` is the default workspace and is usually omitted in examples.
- JSON output is the contract. The CLI is designed to be scripted, not scraped from prose.
- Examples use placeholder hashes, IDs, addresses, and paths. Replace them with values from your own project.
- Exit codes are consistent: `0` complete, `1` failed, `2` invalid request, `3` partial or blocked, `130` cancelled.

## License and third-party material

IndagoRev's authored code is MIT licensed. Vendored engines, bundled tools, challenge material, and SDKs retain their own licenses. See [`LICENSE`](../LICENSE), [`vendor/`](../vendor), [`components/`](../components), and the notices generated in the build directory. Do not redistribute bundled engines or challenge files without checking their terms.
