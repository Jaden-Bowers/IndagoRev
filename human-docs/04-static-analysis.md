# Static analysis

Static analysis answers questions about the file **without executing it**. IndagoRev treats each backend as an independent producer with its own semantics, evidence, and limits. The goal is not to hide those differences behind a single “truth”; it is to let you compare views and decide what the evidence supports.

## Backends at a glance

| Backend | Best for | Typical operations | Notes |
| --- | --- | --- | --- |
| `xair` | Native x86/x64 instruction semantics, CFG, inventory | `inventory`, `semantic`, `cfg` | Linked into the executable; no external install |
| `airece` | Compact views, calls, xrefs, slices, paths, flow, taint | `inspect`, `functions`, `function`, `calls`, `xrefs`, `slice`, `path`, `flow`, `taint`, `evidence` | Linked into the executable |
| `sym` | Bounded symbolic questions | `solve_branch`, `source_to_sink`, `symbolic_slice`, `taint`, `path_condition` | Uses XAIR_SYM and Z3; block-local and conservative |
| `ghidra` | Decompilation, p-code, types, variables, annotations | `import`, `inspect`, `functions`, `decompile`, `tokens`, `assembly`, `xrefs`, `calls`, `strings`, `imports`, `exports`, `types`, `variables`, `cfg`, `pcode`, `control_flow`, `analyze`, `session`, `flush`, `close`, `annotate`, `annotations` | Optional staged Ghidra/JDK |
| `ilspy` | .NET metadata, types, methods, C#/IL views | `inventory`, `types`, `methods`, `decompile`, `assembly`, `references`, `member_refs`, `resources`, `artifact` | Optional bundled worker and .NET runtime |
| `lief` | PE/ELF headers, sections, libraries, resources, notes | `inventory`, `sections`, `libraries`, `resources`, `notes` | Optional staged LIEF SDK |
| `capa` | Capability leads | `capabilities` | Optional bundled upstream worker |
| `floss` | Static, stack, tight, decoded strings | `strings` | Optional bundled upstream worker |
| `wireshark` | Offline PCAP/PCAPNG dissection | `packets` | Optional bundled TShark worker |

`indago capabilities` is authoritative for a given executable. A backend listed here may be absent from a native build.

## The normal static workflow

```sh
indago target import --project demo --file sample.exe
indago analyze --project demo
indago functions --project demo
indago evidence list --project demo
```

Then narrow down:

```sh
# Native inventory and CFG
indago query --project demo --backend xair --operation inventory
indago query --project demo --backend xair --operation cfg

# AIRECE views
indago query --project demo --backend airece --operation functions
indago query --project demo --backend airece --operation disassembly --address 0x140001000
indago query --project demo --backend airece --operation pseudocode --address 0x140001000

# Ghidra view
indago query --project demo --backend ghidra --operation decompile --address 0x140001000
indago query --project demo --backend ghidra --operation pcode --address 0x140001000
```

Use the addresses returned by your own inventory. The examples are placeholders.

## Reading a static result

A result is not just the payload. Check:

- `status`: `completed`, `partial`, `failed`, `cancelled`, `unsupported`, and so on.
- `backend` and `operation`: the producer and request.
- `artifact_sha256`: the exact bytes.
- `revision`: the analysis snapshot.
- `pagination`: `next_offset` or `next_cursor` if more records exist.
- `diagnostic`: missing engine, unsupported input, truncated output, budget hit.
- `scan_may_be_incomplete`: for filtered scans where absence is not proof.
- `partial`: an explicit signal that the result is incomplete.

A `completed` status means the requested page was produced. It does not mean the executable is valid, every function was recovered, or the semantics are complete.

## XAIR and AIRECE

XAIR owns x86/x64 lifting and CFG recovery. AIRECE provides compact views and directed-flow operations. Both are linked into the native executable, so they are available without staging an external tool.

Useful patterns:

```sh
indago query --project demo --backend xair --operation semantic --address 0x140001000
indago query --project demo --backend airece --operation calls --address 0x140001000
indago query --project demo --backend airece --operation xrefs --address 0x140001000
indago query --project demo --backend airece --operation slice --address 0x140001000
indago query --project demo --backend airece --operation flow \
  --source 'value(v0)' --target 'reach@0x140001013'
```

XAIR semantic results include decoded instructions, operations, SSA definitions and uses, flags, memory effects, and completeness. CFG results include functions, blocks, edges, calls, indirect candidates, dominators/postdominators, loops, and reachability.

AIRECE views are available as `compact`, `agent`, `pseudocode`, `disassembly`, and `json`.

## Ghidra

Ghidra provides a second, independent view: decompiled pseudocode, p-code, types, variables, tokens, and annotations. It is optional. A native build does not bundle it; a full build can embed a staged Ghidra/JDK distribution.

```sh
indago query --project demo --backend ghidra --operation functions --max-items 32
indago query --project demo --backend ghidra --operation functions --cursor CURSOR --max-items 32
indago query --project demo --backend ghidra --operation decompile --address 0x140001000
```

Paging is cursor-based for some collections. Reuse the same artifact, session, operation, address, search, collection, and program revision when following `next_cursor`.

Annotations are user assertions, not inferred facts:

```json
{
  "project": "demo",
  "backend": "ghidra",
  "operation": "annotate",
  "address": "0x140001000",
  "arguments": {
    "expected_revision": 0,
    "annotation": {"kind": "rename", "name": "decode_record"}
  }
}
```

Kinds include `rename`, `comment`, `signature`, and `variable_type`. Stale revisions are rejected. Edits increment the Ghidra Program revision and invalidate dependent views.

## Symbolic analysis

The `sym` backend asks bounded questions about a function or block:

```sh
indago query --project demo --backend sym --operation solve_branch --address 0x140001000
indago query --project demo --backend sym --operation path_condition --address 0x140001000
indago query --project demo --backend sym --operation symbolic_slice --address 0x140001000
indago query --project demo --backend sym --operation taint --address 0x140001000
```

A SAT result is a model under stated assumptions. It is **not** proof of reachability from process entry, and it is not an accepted input. The block-local adapter explores both polarities of a native block condition, but it does not reconstruct a whole-program execution path.

Symbolic analysis becomes more useful when seeded by a real capture. See [Runtime analysis](05-runtime-analysis.md).

## The index

The index is how you search across evidence without rereading every JSON document.

```sh
indago index entities --project demo --kind function
indago index entities --project demo --kind string --search password
indago index entities --project demo --kind constant
indago index entities --project demo --address 0x140001000

indago index relations --project demo --kind call
indago index relations --project demo --source ent_ID
indago index claims --project demo --subject ent_ID
indago index compare --project demo --anchor loc_ID
```

Entity kinds include functions, blocks, instructions, operations, SSA values, constants, strings, symbols/imports/exports, types, variables, tokens, and native evidence. Relation kinds include CFG edges, calls, xrefs, membership, SSA definitions/uses, and memory effects.

Important limits:

- Names and function boundaries are backend claims, not identity.
- A call target of zero is not invented as a resolved function.
- Unresolved endpoints stay null with native records retained.
- `compare` shows differing claims at an anchor; it does not decide which is correct.
- Index extraction is capped at 100,000 entities per result.
- Freshness is about static evidence revisions, not a general inference engine.

## Cross-view comparison

The most valuable static workflow is comparing independent views:

1. Find a function in XAIR/AIRECE.
2. Ask Ghidra for its decompilation and p-code.
3. Compare call targets, boundaries, types, and control flow.
4. Record disagreement as evidence, not as a problem to hide.

`function show` is designed for this:

```sh
indago function show --project demo --id fn_ID
```

It returns independent backend views and attributed claims linked by artifact/address. Backend-native relationships and verdicts remain in evidence. No unified supposedly authoritative IR is manufactured.

## Format metadata with LIEF

```sh
indago query --project demo --backend lief --operation inventory
indago query --project demo --backend lief --operation sections
indago query --project demo --backend lief --operation libraries
indago query --project demo --backend lief --operation resources
indago query --project demo --backend lief --operation notes
```

LIEF metadata is descriptive. It does not replace XAIR semantics, Ghidra's Program, or ILSpy metadata identities. PE resource bytes are not automatically extracted; use an explicitly granted transform and the derived-artifact ledger if you need them.

## Capability and string enrichment

```sh
indago query --project demo --backend capa --operation capabilities
indago query --project demo --backend capa --operation capabilities --format dotnet

indago query --project demo --backend floss --operation strings --mode static
indago query --project demo --backend floss --operation strings --mode decoded --address 0x140001000
```

- capa matches are **capability leads**, not proof that a path executes or that a file is malicious.
- FLOSS static offsets use the `file` address space.
- FLOSS stack/tight/decoded results may point to an emulated recovery site, not the string's storage address.
- Non-static FLOSS modes use an upstream analysis/emulation path, but do not natively execute the target image.
- The parser/emulator is not a security sandbox.

## Managed code with ILSpy

```sh
indago query --project demo --backend ilspy --operation inventory
indago query --project demo --backend ilspy --operation types --max-items 32
indago query --project demo --backend ilspy --operation methods --offset 0 --max-items 32
indago query --project demo --backend ilspy --operation decompile --address 0x06000002
indago query --project demo --backend ilspy --operation assembly --address 0x06000002
```

For ILSpy, `--address` is a MethodDef metadata token, not a virtual address. Managed methods do not enter the native `functions` identity table. Dependencies must be explicitly imported; the worker does not search the GAC, host directories, or the network.

## Offline network captures

```sh
indago target import --project case --file capture.pcapng
indago query --project case --backend wireshark --operation packets --max-items 8
```

The adapter is offline only: PCAP/PCAPNG, at most 16 MiB input, at most 64 displayed packets per page. It preserves upstream fields, frame ordinals, stream references, and reassembly pointers. Packet presence is not proof of delivery, a complete capture, a process identity, or application behavior.

## Practical static workflow

A good static pass looks like this:

1. **Route** the artifact: PE, ELF, .NET, archive, capture, source.
2. **Inventory** it: format, architecture, entry point, sections, imports.
3. **Map** functions, strings, constants, and cross-references.
4. **Pick a question**: input validation, configuration decoding, protocol handling, persistence, crypto, anti-analysis.
5. **Use two views** where possible: XAIR/AIRECE for semantics, Ghidra for decompilation and types.
6. **Record** what is established, what is inferred, and what is still unknown.
7. **Escalate to runtime** only when the question genuinely needs execution.

## What static analysis cannot establish

- That a particular input is accepted by a real process.
- That a string is printed, sent, or used at runtime.
- That a branch is reachable from entry under all environments.
- That a decompiled function is semantically equivalent to the binary in every respect.
- That a capability match means malicious behavior.
- That a packet capture proves application delivery.

Those claims need runtime receipts, counterexamples, or independent grading. See [Evidence and trust](08-evidence-and-trust.md).

## Where the details live

- [`docs/static-stage.md`](../docs/static-stage.md)
- [`docs/static-model.md`](../docs/static-model.md)
- [`docs/ghidra-workbench.md`](../docs/ghidra-workbench.md)
- [`docs/managed-analysis.md`](../docs/managed-analysis.md)
- [`docs/enrichment.md`](../docs/enrichment.md)
- [`docs/format-metadata.md`](../docs/format-metadata.md)
- [`docs/offline-network.md`](../docs/offline-network.md)
- [`docs/analysis-depth.md`](../docs/analysis-depth.md)
