# Evidence and trust

IndagoRev's most important design decision is that **evidence and claims are different things**. A backend can produce evidence. A model can make a claim. A report can cite evidence. None of those automatically makes the claim true.

This page explains the trust model, the proof kinds, and the common ways an investigation can sound more certain than it is.

## The evidence chain

```text
artifact bytes (SHA-256)
    │
    ├── analysis job (backend, operation, budget, revision)
    │       │
    │       └── raw evidence (JSON/text/bytes, hash-checked)
    │               │
    │               ├── normalized index (entities, relations, claims)
    │               └── knowledge record (behavior, hypothesis, product)
    │
    └── runtime session (process, thread, module, time)
            │
            └── observation (capture, trace, API event, I/O receipt)
```

Every link matters. If you do not know which artifact, revision, and backend produced a result, you cannot reason about it safely.

## What is stored

- **Immutable artifacts**: the original bytes, addressed by SHA-256.
- **Evidence**: raw backend results, captures, traces, receipts.
- **Revisions**: analysis snapshots.
- **Index records**: derived entities, relations, and claims.
- **Knowledge records**: higher-level assertions with dependencies and freshness.
- **Runtime observations**: time-scoped process/thread/module/API records.
- **Investigations**: owner, board, actions, events, reports, proofs.

The content store is authoritative. Convenience JSON files are mirrors. SQLite and the immutable raw object are what count.

## Identity rules

- Artifact identity is the SHA-256 of the original bytes.
- A location anchor is artifact + address space + exact 64-bit virtual address.
- A discovery (`ent_`) is revision + producer + native JSON pointer.
- Native IDs are scoped to their containing backend document, never global SSA IDs.
- Program/ram/virtual memory locations map to shared program space; external, register, and other backend spaces stay separate.
- Names and function boundaries are backend claims, not identity.
- New discoveries at the same anchor get new entity IDs. Previous discoveries remain available.

These rules prevent the system from silently merging things that merely look similar.

## Freshness

The latest successful or partial result per artifact/backend/operation/address/view/argument scope is “current.” Previous claims inherit superseded freshness. Failed retries do not hide usable earlier knowledge. Use `--history true` or an explicit `--revision` to retrieve prior views.

Freshness is not truth. A current result can still be incomplete, and an old result can still be the best evidence for a historical observation.

## Proof kinds

The proof gate is question-bound. An investigation may declare one `proof_requirements` entry for each required fact. Each question gets a stable ID (`q0`, `q1`, ...). A proof for one question is never copied to another.

The supported proof kinds are deliberately separate rather than a strength ladder:

| Proof kind | Sufficient evidence | What it does not establish | Static or execution |
| --- | --- | --- | --- |
| `recovered_candidate` | Deterministic reconstruction from hash-pinned native evidence, bound to one question and candidate-validation obligation | Correct decoder semantics, output, acceptance, or challenge correctness | Static; a lead only unless this exact proof kind was requested |
| `verified_transformation` | XAIR-decoded native stores reproduce the exact Ghidra byte range and transfer into that same buffer; bounded decoder templates check operands, counters, keys, reset, exit, and exact back edges; a checked continuation connects stages; the final value construction cannot be bypassed or overwritten on the decoded sink path | Initializer invocation, environment-dependent resolver termination, actual sink invocation, indirect callee behavior, input acceptance, or grading | Conditional static transform and argument-byte proof; not a whole-program termination proof |
| `observed_output` | A planned `io_result` experiment and a hash-pinned observation from an explicitly granted runtime session, with the answer equal to the observed scalar | Other runs, accepted input, or independent grading | Execution is required because “observed” is an empirical claim |
| `accepted_input` | Exact stdin bytes and a complete native `io_result`; an external operator oracle bound to the artifact and question matches exact stdout/exit, while a distinct negative input does not | Universal input causality, internal acceptance-path semantics, different environments, or challenge grading | Two bounded executions against a declared I/O contract |
| `independently_graded_challenge_solve` | An operator-side benchmark submission checked by a disjoint evaluator whose hidden answer digest is bound to the catalogue, challenge, artifact, requested question, solver artifact, prepared inputs, and attempt number | Decoder behavior, observed output, accepted-input control flow, clean-room execution, or absence of training-data exposure | The grader must run; target execution is not inherently required |

`proof_requirements` uses exact kind matching. An `observed_output` record cannot satisfy an `accepted_input` question. A correct independent answer cannot silently resolve separate input, rejection, constraint, or output obligations.

A typed report sets `requirements_verified` when every declared question has its exact proof kind. It sets `verified_solve` only when those requirements are complete and the report contains an `independently_graded_challenge_solve` proof.

## The normal report path

Investigations without `proof_requirements` retain the ordinary evidence-backed report path. That path still requires one claim per requested fact and current complete citations. It does not set `verified_solve`.

A report is a snapshot. It does not automatically become a fresh proven claim when later analysis changes. Recheck cited revisions before reusing an old conclusion.

## Claims, citations, and checks

A claim has a fact, text, evidence IDs, and limitations. The report contract checks:

- The fact is one of the declared required facts.
- The evidence exists.
- The evidence is in the pinned component scope/project.
- The evidence is current and complete for the claim.
- An `answered` report covers every fact and has no gaps.

It does **not** check that the prose logically follows from the evidence. That is the difference between citation validation and scientific proof.

Structured checks can verify exact native operands before publication. The supported operations are:

| Operation | Operands | Expected value |
| --- | --- | --- |
| `equal` | One scalar, e.g. native format or architecture | Exact JSON scalar |
| `sum` | Unsigned base, unsigned size | Exact unsigned sum, decimal or hexadecimal |
| `contains` | Base, size, address | Boolean membership in `[base, base + size)` |
| `bits` | One unsigned scalar, plus explicit `mask` | Boolean: all mask bits are set |

Arithmetic and mask operands are checked as unsigned 64-bit values. Negative numbers, floats, malformed numbers, trailing text, and addition/range overflow are rejected. A successful mask test does not establish a universal permission convention.

Checks use the scope-checked, SHA-verified evidence reader. Missing, corrupt, partial-page, or out-of-scope operands are errors, not passed checks. Passing checks are saved as `check_result`; absent checks are marked `not_checked`.

## Audits

Saved reports can be audited later:

```sh
indago harness audit --project demo --id inv_ID --limit 8 --offset 0
```

The audit detects:

- Missing or inconsistent citation metadata.
- Changed citation revisions or source hashes.
- Superseded analysis heads.
- Incomplete results.
- A later Ghidra Program revision in the same persistent session, even when the newer query used a different operation scope.

Statuses:

- `citations_current`: metadata checks found no issue. Not a truth claim.
- `needs_review`: at least one citation needs attention.
- `not_reported`: no saved report.

The audit is read-only. It does not rewrite the report or investigation revision. `source_bytes_verified: false` and `semantic_entailment_checked: false` are explicit. `verified_solve` remains false.

## Common overclaims

These are the mistakes to watch for, whether the author is a human or a model.

### “The string is the answer”

A recovered string is evidence that bytes exist and were constructed. It is not proof that the string is printed, sent, accepted, or correct. It may be a decoy, an intermediate value, or unreachable.

Use `recovered_candidate` only as a lead unless that exact proof kind was requested. Use `verified_transformation` when the transformation and sink are established. Use `observed_output` or `accepted_input` when behavior is claimed.

### “The branch is solved, so the input is accepted”

A SAT model satisfies a block-local condition under stated assumptions. It is not a reachability proof from process entry and not an accepted input. Replay a candidate and a counterexample through a granted experiment, and use an operator oracle for acceptance.

### “The program printed this, so the input is correct”

An observed output is an empirical claim about one run. It does not establish universal input causality or acceptance. Use `observed_output` for the output; use `accepted_input` only with an exact I/O contract and a distinct negative control.

### “The model cited evidence, so the report is verified”

Citations check existence, scope, status, and freshness. They do not check entailment. A report can cite real evidence and still draw a wrong conclusion. Use claim checks, proof requirements, and independent grading where they apply.

### “capa says it can do X, so it does X”

capa matches are capability leads. They do not prove that a path executes or that the file is malicious.

### “The packet is in the capture, so it was delivered”

Packet presence is not proof of delivery, a complete capture, a process identity, or application behavior.

### “No event was observed, so nothing happened”

Missing telemetry is not absence. Collection may have missed events, hit a bound, or lacked a hook. The native records should say what was covered and what was not.

### “The helper agrees with the target, so the algorithm is equivalent”

Agreement on tested inputs is agreement on tested inputs. It is not universal equivalence, a success branch, original-service acceptance, or a verified solve.

## What “verified” means in practice

Use this ladder carefully:

| Word | What it actually means |
| --- | --- |
| Available | The backend is present in the executable |
| Completed | The requested operation produced a result |
| Current | The result is the latest for its scope |
| Cited | A report references an existing evidence record |
| Checked | A structured claim matched exact native operands |
| Requirements verified | Every declared question has its exact proof kind |
| Independently graded | An external evaluator checked the answer |

Only the last one can support a claim of an independently graded solve. Everything else is useful evidence with an explicit scope.

## Data hygiene

- Evidence in `out/` is local and not shipped.
- Public reports must omit credentials, home directories, and raw local logs.
- Do not put owner tokens in model context or target/helper environments.
- Do not put credentials in system manifests; manifests are portable provenance, not secret stores.
- Portable bundles strip active leases and execution grants, but they still contain analysis history. Treat them as sensitive project data.
- SHA-256 record digests are integrity checks, not authentication signatures. The local database and operator are trusted, not hardened against a same-user attacker.

## Safety boundaries

- Host execution is not sandboxed.
- Contained Linux helpers use namespaces, cgroups, seccomp, and a read-only root; they are not a malware VM.
- Windows-native generated helpers fail closed.
- QEMU guests are a narrow boot-disk profile, not a general OS sandbox.
- Parser workers are process-isolated but not hostile-code sandboxes.
- WSL is not a containment boundary.
- The harness action allowlist is not a malware sandbox.

## Where the details live

- [`docs/solve-verification.md`](../docs/solve-verification.md)
- [`docs/claim-validation.md`](../docs/claim-validation.md)
- [`docs/report-audit.md`](../docs/report-audit.md)
- [`docs/static-model.md`](../docs/static-model.md)
- [`docs/knowledge-workbench.md`](../docs/knowledge-workbench.md)
- [`docs/harness.md`](../docs/harness.md)
- [`docs/builtin-harness.md`](../docs/builtin-harness.md)
