# Interfaces

IndagoRev has several front ends over the same project store. They do not each have their own analysis engine. The CLI, terminal workbench, desktop GUI, and Pi frontend all talk to the native core and the same evidence model.

That means you can create a project in one interface and inspect it in another. It also means a limitation in the core shows up everywhere.

## Which interface should I use?

| Interface | Best for | Platform | Requires |
| --- | --- | --- | --- |
| CLI | Scripting, automation, exact JSON, harness work | Windows, Linux | Native build |
| Terminal workbench (`indago-tui`) | Fast browsing of projects, functions, evidence, jobs | Linux/Unix with ncursesw | Native build + ncursesw |
| Desktop GUI | Pair-reversing with code views and chat | Windows 10+ | Native build + Node + `agent/` dependencies |
| Pi frontend | Agentic coding-style investigation | Windows/Linux | Native build + Node 22+ + pnpm |
| Built-in harness | IndagoRev drives one local/OpenRouter model | Windows/Linux | Native build + configured provider |

If you are unsure, start with the CLI. It is the most complete and the least ambiguous.

## CLI

The CLI is the contract. Every other interface ultimately calls the same core.

```sh
indago version
indago capabilities
indago project create --name demo
indago target import --project demo --file sample.exe
indago analyze --project demo
```

Useful properties:

- JSON output, stable exit codes.
- Request files for complex operations.
- Works over SSH and in scripts.
- Supports synchronous and asynchronous jobs.
- Exposes the harness, runtime, knowledge, graph, batch, bundle, and guest surfaces.
- No GUI or terminal dependency.

See [CLI tour](03-cli-tour.md) for the full command map.

## Terminal workbench

`indago-tui` is an interactive ncursesw front end. It reads and writes the same workspace as the CLI. Analysis and harness work run through the same `StaticService` paths. The workbench adds no separate execution model.

### Build and launch

```sh
cmake --preset linux-native
cmake --build --preset linux-native --target indago-tui
./out/native-Linux/tui/indago-tui --workspace .indago
```

Options:

```text
indago-tui [--workspace DIR] [--project NAME]
```

If ncursesw is not found, CMake prints “ncursesw not found - skipping indago-tui build” and the target is not produced. The workbench needs at least 48 columns by 8 rows.

### Screen layout

Each page has four bands:

1. Banner: product name, workspace path, spinner while busy, current `project :: target`.
2. Page title with `selected/total` for list pages.
3. List or form body.
4. Per-page help line and status line.

Errors are shown in the error style and cleared when the next action begins.

### Common keys

| Key | Action |
| --- | --- |
| `Up` / `Down` or `k` / `j` | Move one row |
| `PgUp` / `PgDn` or `-` / `space` | Move one page (10 rows) |
| `Home` / `End` or `G` | First or last row |
| `Enter` | Open, select, or run |
| `Esc` / `b` / `Left` | Back |
| `r` or `F5` | Refresh |
| `q` | Quit on Projects; open Query on most list pages |

Prompts accept typed text and require `Enter`; `Esc` cancels. Confirmation dialogs require `y` or `n` and then `Enter`.

### Pages

**Projects**

| Key | Action |
| --- | --- |
| `Enter` / `Right` | Open project and switch to Targets |
| `n` | Create a project |
| `i` | Import a target |
| `c` | Show capabilities |
| `r` / `F5` | Reload |
| `q` | Ask to quit |

**Targets**

| Key | Action |
| --- | --- |
| `Enter` / `Right` | Make the highlighted target active |
| `a` | Run the static analysis profile in the background |
| `i` | Import a file (`~` is expanded) |
| `g` | Functions |
| `e` | Evidence |
| `J` | Jobs |
| `h` | Harness |
| `q` | Query form |
| `p` | Project info |
| `c` | Capabilities |

**Functions**

| Key | Action |
| --- | --- |
| `Enter` / `d` | AIRECE disassembly |
| `p` | AIRECE pseudocode |
| `x` | XAIR CFG |
| `f` | Set an address-substring filter |
| `F` | Clear the filter |
| `t` / `e` / `J` / `q` | Targets / Evidence / Jobs / Query |

**Evidence**

| Key | Action |
| --- | --- |
| `Enter` | Open record; the detail page verifies the SHA-256 of the blob before showing it |
| `r` / `F5` | Reload |
| `t` / `g` / `J` / `q` | Targets / Functions / Jobs / Query |

**Jobs**

| Key | Action |
| --- | --- |
| `Enter` | Job detail |
| `k` | Cancel (confirmation) |
| `r` / `F5` | Reload |
| `t` / `g` / `e` / `q` | Targets / Functions / Evidence / Query |

**Query**

Fields: backend (default `airece`), operation (default `function`), address, view (default `disassembly`).

| Key | Action |
| --- | --- |
| `Up` / `Down` | Move between fields and the run row |
| `Enter` | Edit the selected field, or run |
| `r` / `R` | Run the query |
| `Esc` / `b` | Back |

The result opens on the detail page. `J` toggles text and raw JSON.

**Harness**

| Key | Action |
| --- | --- |
| `Enter` | Show the investigation record |
| `n` | Create an investigation |
| `r` | Run `explore`; requires an owner lease acquired by creating it here in this session |
| `a` | Recorded actions |
| `e` | Recorded events |
| `R` / `F5` | Reload |

Creating an investigation prompts for objective, owner mode (`builtin` or `external`), model/endpoint when built-in, required facts (comma-separated), and max actions.

**Detail**

| Key | Action |
| --- | --- |
| `Up` / `Down` or `k` / `j` | Scroll one line |
| `PgUp` / `PgDn` or `-` / `space` | Scroll one page |
| `Home` / `End` | First or last line |
| `Left` / `Right` or `h` / `l` | Pan horizontally |
| `/` | Find |
| `n` | Next match |
| `J` | Toggle text/raw JSON |
| `Esc` / `b` / `Left` | Back |

### Typical TUI workflow

1. `Enter` to open a project.
2. `i` to import a target.
3. `a` to run static analysis.
4. `g` to browse functions, or `e` / `J` for evidence and jobs.
5. `h` to open Harness, `n` to create an investigation, `r` to explore.

The Harness page reads investigations directly from the workspace and is independent of the CLI harness process. Actions and events reflect records written by `harness_action`; they are not a live log stream.

### TUI limits

- Requires ncursesw; the pty test suite requires a Unix pty.
- Inference is optional; a built-in `explore` needs a reachable provider.
- The Harness page does not cross-navigate to Evidence; `e` opens investigation events.
- Analysis and `explore` run on a background thread while the banner shows a spinner. `Esc` while busy requests cancellation.

The detailed engineering notes are in [`docs/terminal-workbench.md`](../docs/terminal-workbench.md) and [`docs/terminal-workbench-development.md`](../docs/terminal-workbench-development.md).

## Desktop GUI

The desktop GUI is a C++20 / Dear ImGui pair-reversing workbench. The first platform backend is Windows 10+ Win32/D3D11. Linux/macOS desktop backends are not implemented yet.

### Build and run

For a double-click folder package:

```powershell
./tools/package-gui.ps1
```

This creates `out/IndagoRev-Desktop` with its own Node runtime and lock-pinned Pi installation. Double-click `IndagoRev.exe` there and use **Choose folder**. Keep the whole package together.

For development:

```powershell
cmake -S gui -B out/gui -G "Visual Studio 17 2022" -A x64
cmake --build out/gui --config Release --parallel 4
./tools/run-gui.ps1 -Project C:/path/to/investigation
```

The launcher defaults to `out/build/Release/indago.exe` and Node on PATH; `-Executable` and `-Node` override those. Ghidra views require a native build with the Ghidra worker available.

### Workflow

1. Open a project directory. Browse subdirectories with the Project panel.
2. Click a PE/ELF and confirm **Analyze**. Selection alone does not import or analyze it.
3. Ghidra standard analysis runs, followed by a checkpointed decompile pass over discovered functions.
4. Continuous panes show function pseudocode and the address-ordered instruction listing, including instructions outside functions. Main is selected when identified; otherwise the native entry.
5. Click a line to synchronize using Ghidra address mappings. Unmapped instructions fall back to the containing function.
6. Click a UTF-8 source file to edit it (1 MiB limit). Save explicitly; external changes reject stale saves.
7. Select code lines (Shift-click for a range) or highlight source text, then click **AI reference**. The pending quote includes original text, artifact hash, file, byte/line range, backend/function, program revision, evidence IDs, and overlapping native mappings. Up to eight references of 16 KiB each.
8. Ask a focused question in Agent Chat. Sessions reuse Pi and the native knowledge store. Replies stream; cancellation stops the current request.

**Evidence / Edits** exposes function rename, C function signature changes, and retyping a recovered variable using its symbol ID and an existing Ghidra type path. Edits use revision-checked Ghidra transactions, save the Program, and invalidate displayed code/references. They are user assertions, not backend-inferred facts.

### Agent settings

Choose LM Studio, OpenRouter, or another OpenAI-compatible provider. Set endpoint, model ID, output-token cap, and an API-key environment-variable name. Keys are not stored in UI settings or sent on command lines. Remote endpoints must use HTTPS; HTTP is accepted for loopback only. Provider selection is explicit; there is no automatic remote fallback.

Settings persist in the project's ignored `.indago-desktop/` directory. Token counts come from provider usage events. The context bar is last request input including cache reads divided by provider-reported capacity, not an exact live tokenizer count. Effective output tok/s includes tool time and prefill.

### Saved analysis

The default `.indago-desktop/` contains native workspace metadata, evidence, chat, and hash/revision-bound listing checkpoints. An optional **Analysis folder** can be chosen before opening the project. Use a dedicated folder per project.

Ghidra rejects dot-prefixed path components, so in that case its durable Program database lives under `IndagoRev-GhidraProjects/` at the nearest non-dot ancestor. The native worker's `program-location.json` records the actual database location. Keep that directory with the analysis workspace.

Cancel preserves completed functions. Failed decompilations and scan/output limits remain explicitly incomplete. **Reload saved analysis** does not silently retry expensive failures or rerun standard analysis.

### GUI boundaries

- The policy prohibits target execution and asks the agent to obtain approval before changing original files or program annotations.
- This is **not a sandbox or a hard authorization boundary**: Pi shell tools retain host access.
- Use trusted inputs or an appropriate lab.
- Cancellation/exit can leave uncertain tool effects; inspect receipts before retrying writes.
- Worker lifetime is tied to the Windows GUI job object; persistent project data remains on disk.
- The initial editor is plain text: no syntax coloring, debugger controls, terminal emulation, graph canvas, or rich Markdown renderer.

See [`gui/README.md`](../gui/README.md).

## Pi frontend

Pi is a coding-agent frontend with direct native tools. It is the most flexible way to combine ordinary source editing and shell work with IndagoRev analysis.

### Requirements

- Node.js 22+
- pnpm
- A built IndagoRev CLI
- A configured local model server, or a remote OpenAI-compatible provider

Install pinned dependencies:

```sh
pnpm --dir agent install --frozen-lockfile --ignore-scripts
```

### Start

```sh
node agent/cli.mjs \
  --exe PATH_TO_INDAGO \
  --cwd CASE_DIRECTORY \
  --target TARGET_FILE \
  --state NEW_STATE_DIRECTORY \
  --mode knowledge \
  --authority host
```

`target` is relative to `cwd`; other paths are relative to your shell directory.

LM Studio defaults to its localhost port and the development Qwen model. Override with `--model MODEL_ID` and `--endpoint OPENAI_COMPATIBLE_BASE_URL`. Remote providers use an environment-variable reference:

```sh
node agent/cli.mjs ... --provider NAME --endpoint URL --api-key-env ENV_NAME
```

The named variable must already exist in the launcher process. API keys are never written into agent state.

### Modes

| Mode | Behavior |
| --- | --- |
| `plain` | Normal Pi coding tools plus native CLI location and usage context |
| `tools` | Adds direct IndagoRev tool adapters |
| `knowledge` | Compact investigation state, receipts, and a compaction checkpoint |

All modes use the same native executable and host environment. Pi reads complete small source files and supports normal scripts, file editing, and shell commands. On Windows, Git Bash is selected when installed; PowerShell and explicit WSL tool support the other environments.

### Authority

- `--authority analysis` is the default. It prohibits original-target execution while allowing generated helpers.
- `--authority host` explicitly permits original-target execution and desktop capture.

These are operating policies for a trusted coding session, not a host sandbox.

### Direct tools

`program_open`, `analysis_tools`, `analyze`, `decompile`, `functions`, `xrefs`, `runtime`, `run_experiment`, `native_command`, `program_search`, `knowledge_search`, `remember`, and `wsl`.

`native_command` accepts argv plus optional native JSON, exposing less-common operations without another controller protocol. `run_experiment` provides named argument/stdin/file/environment cases through native runtime I/O.

### Noninteractive use

```sh
node agent/cli.mjs ... --prompt TEXT --timeout 540000 --max-generations 16
```

Logs are capped at 32 MiB per invocation. A final prose response is kept for review; it is never automatically labeled a verified solve.

See [`agent/README.md`](../agent/README.md) and [`agent/recipes.md`](../agent/recipes.md).

## Built-in harness

Built-in mode is an interface in the sense that you configure a provider and then use `harness explore` instead of driving every proposal yourself. The model is still bounded by the same controller, scope, budgets, and proof gates.

```sh
indago harness profile --request profile.json
indago harness explore --request explore.json
indago harness controller --project demo --id inv_ID
```

Use it when you want IndagoRev to run the investigation loop. Use external mode when you want your own agent, script, or human policy to own the reasoning.

## Shared properties

All interfaces share:

- The same workspace and project store.
- The same artifact hashes and evidence revisions.
- The same backend availability (from the executable, not the interface).
- The same proof boundaries.
- The same safety limits.

What differs is convenience, not truth. A confident GUI chat and a JSON report are both subject to the same evidence rules.

## What does not exist yet

- A Linux or macOS desktop GUI backend.
- A stable gRPC or MCP frontend in this repository (the boundary is designed for it, but JSON is the implemented transport).
- A single-file GUI distribution with embedded analysis engines and Node.
- A general-purpose multi-user server or remote authentication boundary.
