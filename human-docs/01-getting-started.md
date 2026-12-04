# Getting started

This page takes you from a fresh clone to a first project, a first static analysis, and a first look at the evidence store. It deliberately uses the smallest useful build profile.

## What you need

### All platforms

- Git
- CMake 3.25 or newer
- Python 3 (used at build time to generate Z3 sources, not to run IndagoRev)
- A C17/C++20 compiler
- Network access for the first configure, so CMake can fetch the pinned Z3 source
- Several GiB of free disk for the build

### Windows

- Visual Studio 2022 or Build Tools with **Desktop development with C++**
- A Windows SDK
- PowerShell 7 is useful for the smoke-test scripts

### Linux / WSL

On Ubuntu 24.04:

```sh
sudo apt-get update
sudo apt-get install build-essential cmake ninja-build python3 git libssl-dev pkg-config
```

Build inside the Linux filesystem when using WSL, not on a mounted Windows drive. It is much faster and avoids path/permission oddities.

## Clone

```sh
git clone --recurse-submodules https://github.com/Jaden-Bowers/IndagoRev.git
cd IndagoRev
```

Already cloned without submodules?

```sh
git submodule update --init --recursive
```

The three XAIR submodules are pinned by the parent repository. Do **not** use `git submodule update --remote` as a build step; the recorded revisions are the tested ones.

## Build the native core

The `windows-native` and `linux-native` presets build the core executable, the linked XAIR/AIRECE engines, Z3, SQLite, and zstd. They do **not** stage Ghidra, ILSpy, LIEF, capa/FLOSS, TShark, Frida, or DynamoRIO. Those are optional and are covered in [Building, testing, troubleshooting](09-building-testing-troubleshooting.md).

### Windows

```powershell
cmake --preset windows-native
cmake --build --preset windows-native
.\out\native-Windows\Release\indago.exe version
```

### Linux

```sh
cmake --preset linux-native
cmake --build --preset linux-native
./out/native-Linux/indago version
```

The first configure downloads the pinned Z3 source. Later builds use its cache. If the build runs out of memory, reduce parallelism:

```sh
cmake --build --preset linux-native --parallel 2
```

The native presets disable test executables and cap the build at four jobs.

## Verify what you built

```sh
./out/native-Linux/indago version
./out/native-Linux/indago capabilities
```

`version` reports the executable version and which major components are linked. `capabilities` reports the backends and runtime features actually available in *that* executable. Availability is not the same as correctness or qualification: a backend can be present and still return partial or unsupported results.

A native build will usually report that optional engines are missing. That is expected. A full build requires staging those engines first and using a `*-full` preset.

## First project

Use a small, trusted PE or ELF file. The examples below use `sample.exe`; substitute your file and executable path.

```sh
./out/native-Linux/indago --workspace .indago project create --name demo
./out/native-Linux/indago --workspace .indago target import --project demo --file sample.exe
```

`target import` copies the file into a SHA-256 content-addressed store. The project now references immutable bytes. Later analysis never rewrites the original artifact.

Run the default static analysis:

```sh
./out/native-Linux/indago --workspace .indago analyze --project demo
```

The default profile asks for XAIR inventory, AIRECE inspect/functions, XAIR CFG, and Ghidra import/functions. If Ghidra is not available in your build, those steps will report an unavailable or partial result rather than silently pretending to succeed. For a minimal first run, you can query XAIR directly:

```sh
./out/native-Linux/indago --workspace .indago query --project demo --backend xair --operation inventory
```

Then inspect what was found:

```sh
./out/native-Linux/indago --workspace .indago functions --project demo
./out/native-Linux/indago --workspace .indago evidence list --project demo
```

Pick an address from the inventory or function list and ask a backend for a view:

```sh
./out/native-Linux/indago --workspace .indago query \
  --project demo --backend ghidra --operation decompile --address 0x140001000

./out/native-Linux/indago --workspace .indago query \
  --project demo --backend airece --operation disassembly --address 0x140001000
```

Addresses in examples are placeholders. Use the addresses your own artifact actually contains.

## Read the output like an engineer

Most commands print one JSON object. Useful fields are usually:

- `status`: `completed`, `partial`, `failed`, `cancelled`, and so on.
- `backend` and `operation`: who produced the result.
- `artifact_sha256`: which bytes were analyzed.
- `revision`: which analysis snapshot produced it.
- `evidence_id` or `evidence` references: where the raw result is stored.
- `pagination`: `next_offset` or `next_cursor` when there is more.
- `diagnostic`: why something was unavailable or incomplete.

Do not treat the presence of a field as proof that the analysis was complete. Read `status`, `partial`, and any diagnostics.

## Open the terminal workbench (optional)

The ncurses workbench reads and writes the same workspace as the CLI. Build it explicitly because the native presets only list the `indago` target:

```sh
cmake --build --preset linux-native --target indago-tui
./out/native-Linux/tui/indago-tui --workspace .indago
```

If ncursesw is missing, CMake prints a message and does not build the target. The workbench needs at least 48 columns by 8 rows. Its pages are Projects, Targets, Functions, Evidence, Jobs, Query, Harness, and Detail. The full key map is in [Interfaces](07-interfaces.md).

## Optional next steps

- **Windows desktop GUI**: build the native CLI, install the `agent/` Node dependencies, then use `tools/run-gui.ps1`. See [Interfaces](07-interfaces.md) and [`gui/README.md`](../gui/README.md).
- **Pi coding agent**: install Node 22+ and pnpm, run `pnpm --dir agent install --frozen-lockfile --ignore-scripts`, then use `node agent/cli.mjs ...`. See [Harness and agents](06-harness-and-agents.md).
- **Full engine set**: stage Ghidra/JDK, ILSpy, LIEF, capa/FLOSS, TShark, Frida, DynamoRIO, and the emulation worker, then build with `windows-full` or `linux-full`. See [Building, testing, troubleshooting](09-building-testing-troubleshooting.md).

## First-run checklist

- [ ] `indago version` succeeds.
- [ ] `indago capabilities` shows the backends you expect.
- [ ] `project create` and `target import` produce a target ID and artifact hash.
- [ ] At least one static query returns `completed` or an explicit `partial` with a diagnostic.
- [ ] `evidence list` shows records tied to the artifact you imported.
- [ ] You know which workspace directory you are using.
- [ ] You are only running files you trust on this host.

## Common first-run problems

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| CMake says a submodule is missing | Clone was not recursive | `git submodule update --init --recursive` |
| First configure hangs or fails fetching Z3 | No network access | Configure on a connected machine, or point `XAIR_Z3_SOURCE_ROOT` at an existing checkout |
| `ghidra` queries are unavailable | Native preset does not bundle Ghidra | Stage Ghidra/JDK or use XAIR/AIRECE first |
| `indago-tui` target does not exist | ncursesw not found | Install the ncursesw development package, reconfigure |
| Workspace cannot be opened | Newer schema than your executable | Use the executable that created the workspace, or migrate deliberately; do not downgrade by hand |
| `target import` fails on a large archive | Only native-file import is implemented | Extract the member yourself, then import the extracted file |
| Runtime command says the target is not stopped | Debugger sessions must be stopped before inspection | `runtime pause` or use a breakpoint/continue flow |

For more, see [Building, testing, troubleshooting](09-building-testing-troubleshooting.md).
