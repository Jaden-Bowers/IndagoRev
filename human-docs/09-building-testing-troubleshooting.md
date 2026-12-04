# Building, testing, troubleshooting

This page covers the build profiles, optional engine staging, the test surface, and the problems people actually hit.

## Build profiles

| Preset | What it builds | Tests | Optional engines | Notes |
| --- | --- | --- | --- | --- |
| `windows-native` | Native core, linked XAIR/AIRECE/CFG/SYM, Z3, SQLite, zstd, Windows DbgEng | Off | Not included | Fastest supported Windows build |
| `linux-native` | Native core, linked XAIR/AIRECE/CFG/SYM, Z3, SQLite, zstd | Off | Not included; GDB may be unstaged | Fastest supported Linux build |
| `windows-full` | Core plus bundled Ghidra/JDK, ILSpy, capa/FLOSS, TShark, Frida, DynamoRIO, emulation worker, LIEF | On | Required | Rejects missing required capabilities |
| `linux-full` | Core plus bundled engines and private GDB | On | Required | Rejects missing required capabilities |

The native presets deliberately use empty dedicated staging paths so local development payloads cannot mask clone/build defects.

### Build commands

```sh
# Linux native
cmake --preset linux-native
cmake --build --preset linux-native

# Windows native
cmake --preset windows-native
cmake --build --preset windows-native

# Full builds after staging
cmake --preset linux-full
cmake --build --preset linux-full

cmake --preset windows-full
cmake --build --preset windows-full
```

The equivalent explicit CMake option for a full build is `-DINDAGO_REQUIRE_FULL_ANALYSIS=ON`.

A full build writes `capabilities.full.json` with the executable hash and no local file paths. For an existing build:

```sh
node tools/check-build-capabilities.cjs EXE full MANIFEST.json
```

This is an availability gate, not production qualification. Publish the portable manifest, not raw capabilities output that may contain local paths.

## Dependencies and checkout

- CMake 3.25+
- Python 3 (build-time Z3 source generation)
- C17/C++20 compiler
- Git
- Windows: Visual Studio 2022 C++ tools + Windows SDK
- Linux: C++20 compiler, Ninja, Python 3, OpenSSL development/static libraries, pkg-config
- Optional: Git LFS for Frida's development libraries

Initialize submodules:

```sh
git submodule update --init --recursive
```

Do **not** use `git submodule update --remote` as a reproducible build step. The parent commit records the tested engine revisions. Historical patches in `components/patches/` are already incorporated in those revisions; do not apply them again.

## Optional engine staging

A native build is not the complete development bundle. Missing engines are reported by `capabilities` and `runtime capabilities`; they are not silently supplied by a fresh clone.

| Engine | Staging guidance |
| --- | --- |
| Ghidra + JDK | [`docs/ghidra-workbench.md`](../docs/ghidra-workbench.md) |
| GDB, DynamoRIO, Frida, rr | [`docs/runtime-engines.md`](../docs/runtime-engines.md) |
| ILSpy + .NET runtime | [`docs/managed-analysis.md`](../docs/managed-analysis.md) |
| capa + FLOSS | [`docs/enrichment.md`](../docs/enrichment.md) |
| LIEF SDK | [`docs/format-metadata.md`](../docs/format-metadata.md) |
| TShark | [`docs/offline-network.md`](../docs/offline-network.md) |
| QEMU | [`docs/qemu-guests.md`](../docs/qemu-guests.md) |
| Emulation worker | [`docs/pre-task8-and-protection.md`](../docs/pre-task8-and-protection.md) |

Frida's two large static development libraries are Git LFS objects. Install Git LFS and run `git lfs pull` before building its worker. Native-core builds do not link those libraries.

Linux Wireshark staging uses the current user's XDG cache by default, with `INDAGO_WIRESHARK_SDK` and `INDAGO_WIRESHARK_BUILD` overrides. The SDK directory must end in `wireshark-sdk`. Legacy rr package inspection accepts `INDAGO_RR_PACKAGE` and `INDAGO_RR_PACKAGE_STAGE`; source-built rr remains the supported replay path.

### A custom full build

```sh
cmake -S . -B out/full -DCMAKE_BUILD_TYPE=Release -DINDAGO_BUILD_TESTS=OFF
cmake --build out/full --config Release --parallel 4
```

That configuration discovers the platform's `out/runtime-payload` and `out/lief-sdk` staging directories. Unlike the native preset, the default Linux configuration requires staged GDB. `INDAGO_BUNDLE_PROFILE` controls payload trimming, not which engines are installed. Do not assume all engines are present; inspect capabilities on the finished executable.

## Tests

### Native CTest suite

Configure with tests enabled, then build and run:

```sh
cmake -S . -B out/test-build -DCMAKE_BUILD_TYPE=Release -DINDAGO_BUILD_TESTS=ON
cmake --build out/test-build --parallel 4
ctest --test-dir out/test-build --output-on-failure
```

The suite includes core contracts, static model, knowledge, harness, model controller, HTTP, runtime paths, helper workspace, experiments, XAIR queries, AIRECE operations, and platform-specific CLI smoke tests. Each test is bounded.

### Native clone smoke

```powershell
powershell -NoProfile -File tests/native_clone_smoke.ps1 -Executable PATH
```

This checks CLI startup, import, XAIR inventory/CFG/semantics, and persisted AIRECE evidence. It uses a synthetic control-flow PE and never executes the target. Partial native verdicts are expected; this is a build smoke check, not full engine or challenge qualification.

### Static gate

```powershell
powershell -NoProfile -File tests/static_gate.ps1
```

The integration gate requires Ghidra/JDK and tests fresh PE and ELF through persisted evidence.

### Runtime smoke

```sh
# Linux
bash tests/runtime_smoke.sh
bash tests/runtime_attach_smoke.sh

# Windows
powershell -NoProfile -File tests/runtime_smoke.ps1
powershell -NoProfile -File tests/runtime_attach_smoke.ps1
```

These exercise import/inventory, launch, relocation, breakpoint, captured-state symbolic branch alternatives, memory, step, trace, persisted evidence, detach, and attach/pause/detach. Build the harmless fixture with the `indago_runtime_fixture` CMake target, or compile `tests/runtime_fixture.c`.

### TUI tests

```sh
cmake --preset linux-native -DINDAGO_BUILD_TESTS=ON
cmake --build --preset linux-native --target indago_tui_tests
./out/native-Linux/tui/indago_tui_tests ./out/native-Linux/tui/indago-tui
```

Or:

```sh
ctest --test-dir out/native-Linux -R indago_tui --output-on-failure
```

The suite drives the real binary through a pseudo-terminal and reconstructs the screen, so assertions check what the program actually paints. It requires `forkpty`; on Windows the test binary reports that it is skipped.

### Harness and CLI smoke

```sh
# Linux
bash tests/harness_cli_smoke.sh
bash tests/knowledge_cli_smoke.sh

# Windows
powershell -NoProfile -File tests/harness_cli_smoke.ps1
powershell -NoProfile -File tests/knowledge_cli_smoke.ps1
```

### Bounded qualification

```powershell
powershell -NoProfile -File tests/bounded_qualification.ps1
```

```sh
bash tests/bounded_linux_qualification.sh
```

These have a 480-second suite watchdog and per-case limits. They are development checks, not production certification. They intentionally stop rather than exhaust disk or run indefinitely.

### Pi tests

```sh
pnpm --dir agent test
```

Set `INDAGO_TEST_EXE` to enable real native integration tests. Mock-provider tests verify wiring, not reasoning quality.

### Benchmark preparation

```sh
node agent/benchmark.mjs prepare --exe PATH_TO_INDAGO --corpus CORPUS_ROOT --archive PATH_TO_7Z --output NEW_OUTPUT_DIRECTORY
node agent/preflight.mjs --prepared OUTPUT_DIRECTORY/prepared.json
node agent/benchmark.mjs run --prepared OUTPUT_DIRECTORY/prepared.json
```

Preparation validates the frozen catalogue, extracts challenge files, verifies hashes, and creates independent directories. It does not call a model or execute a challenge. It refuses to overwrite an existing output directory.

## Troubleshooting

### Build and configure

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Missing XAIR submodule` | Clone was not recursive | `git submodule update --init --recursive` |
| First configure tries to fetch Z3 and fails | No network | Configure on a connected machine, or set `XAIR_Z3_SOURCE_ROOT` to an existing checkout |
| Build runs out of memory | Four parallel jobs is too much | `cmake --build ... --parallel 2` |
| `ncursesw not found` | Missing ncursesw development package | Install it and reconfigure; TUI is optional |
| Full preset rejects missing engines | Engines were not staged | Stage them first, or use a native preset |
| OpenSSL static link errors on Linux | Missing dev/static libraries or pkg-config | Install `libssl-dev`, `pkg-config`, and the private archive dependencies reported by `openssl.pc` |
| Ghidra queries fail | Ghidra/JDK not bundled or `GHIDRA_HOME`/`INDAGO_GHIDRA_HEADLESS` not set | Stage Ghidra or point the unbundled build at an installation |
| GDB queries fail on Linux | GDB not staged | Stage GDB, or use `INDAGO_ALLOW_UNSTAGED_GDB` only for a native build that does not need it |

### Workspace and evidence

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unsupported database version` | Workspace was created by a newer executable | Use the newer executable; do not manually downgrade |
| Old evidence is missing from the index | Workspace predates an index migration | `indago index rebuild --project NAME` |
| `target import` rejects an archive | Only native-file import is implemented | Extract the member yourself, then import it |
| Evidence show fails hash verification | Corrupt or tampered content store | Stop using that record; restore from a backup or re-import |
| Bundle import fails | Destination exists, or hashes/foreign keys do not match | Import into a new workspace; inspect the staging directory |
| Bundle export says jobs/sessions are active | Live work is not settled | Finish or cancel jobs and runtime sessions first |

### Runtime

| Symptom | Cause | Fix |
| --- | --- | --- |
| `runtime attach` is denied | OS permissions, Yama, container policy | Adjust permissions deliberately, or launch instead of attach |
| Breakpoint never hits | Wrong module/address, deferred module, or loader stop | Inspect `modules`, use `static-address`/`rva`, continue past the loader stop |
| Target is not stopped | Debugger sessions must be paused/stopped before inspection | `runtime pause`, or use a breakpoint/continue flow |
| Trace ends early | Step cap, deadline, or target blocking | Increase budget within limits; inspect partial evidence |
| Instrumentation misses events | Hooks unavailable, event cap, direct syscalls, loader timing | Read the partial summary; do not infer absence |
| `runtime cancel` did not kill the target | Cancel interrupts a bounded trace; it is not a process kill | Use `pause`, `terminate`, or the experiment cleanup path |
| QEMU guest fails | Wrong image format, missing KVM, profile mismatch, image too large | Check the documented boot-disk profile and pinned identities |

### Harness and models

| Symptom | Cause | Fix |
| --- | --- | --- |
| `explore` says inference is not allowed | `allow_inference` was not set | Set it explicitly; the product does not silently enable inference |
| Provider is unreachable | Wrong endpoint, model not served, or firewall | Check `harness profile`, `capabilities`, and the provider logs |
| `no owner lease` in TUI | Investigation was created in another session/process | Create a new investigation from the TUI, or use the CLI |
| `expected_revision` conflict | Another mutation advanced the investigation | Re-read `harness show`, then retry with the current revision |
| Report is `partial` with gaps | The model did not cover all required facts | That is a valid result; inspect the gaps, do not relabel it |
| Report is `answered` but `verified_solve: false` | Normal: citations are not independent grading | Use the proof/independent-grading path if you need a verified solve |
| Model output is malformed | Provider/protocol issue | The controller allows a bounded number of repairs, then reports failure |

### Performance and disk

- The first Z3/native build can take several minutes and a few GiB.
- Full bundles with Ghidra/JDK are large (roughly 1.3–1.4 GB for the full Ghidra distribution).
- Development tests use bounded storage guards; do not run them on a nearly full disk.
- Linux tests may need a disk-backed `TMPDIR`; some hosts have a small tmpfs that correctly fails the 20 GiB storage floor.
- The build caches generated payloads. Unchanged payload inputs preserve timestamps to avoid rebuild churn.

## Cleaning up safely

**Do not run `git clean -fdx` as a cleanup shortcut.** It can remove staged engines, analysis history, local challenge data, and model credentials that are expensive or impossible to reconstruct.

Safe cleanup is explicit:

- Remove only build directories you created.
- Use `retention plan` / `retention quarantine` for unreferenced content objects; quarantine is recoverable.
- Do not delete `.indago/`, `out/`, `work/`, `flare-on-chals/`, or `ghidra/` unless you know exactly what is there.
- Do not manually downgrade a workspace schema.

## Where the details live

- [`docs/building.md`](../docs/building.md)
- [`docs/current-capabilities.md`](../docs/current-capabilities.md)
- [`docs/repository-layout.md`](../docs/repository-layout.md)
- [`docs/terminal-workbench.md`](../docs/terminal-workbench.md)
- [`docs/terminal-workbench-development.md`](../docs/terminal-workbench-development.md)
- [`docs/bounded-qualification.md`](../docs/bounded-qualification.md)
- [`docs/build-churn.md`](../docs/build-churn.md)
