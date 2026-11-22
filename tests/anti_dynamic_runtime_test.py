"""Verify fixture behavior through Indago's CLI and stored runtime evidence."""

import argparse
import json
from pathlib import Path
import tempfile

from anti_dynamic_support import FIXTURES, execute, functional_cases, sha256, success_case, validate


def check(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def run_io(cli, request, fixtures):
    cases = [success_case(fixture, "native", observe)
             for fixture in FIXTURES for observe in (False, True)]
    cases.extend(case for case in functional_cases(False) if case.name.startswith("zero-limit-"))
    for case in cases:
        label = f"{case.fixture}/{case.name}"
        binary = fixtures / f"indago_anti_{case.fixture}"
        digest = sha256(binary)
        receipt = request("io-run", file=str(binary), artifact=digest, argv=case.args,
                          input_hex="", trusted_target_ack=True, environment={"LC_ALL": "C"},
                          timeout_ms=5000, max_output_bytes=4096)
        observation = receipt["observation"]
        readback = cli("runtime", "observations", "--project", "fixtures",
                       "--session", receipt["id"], "--id", observation["id"])
        check(readback["observations"] == [observation], f"{label}: stored receipt differs")
        data = observation["data"]
        check(observation["kind"] == "io_result" and data["complete"] is True
              and data["artifact_sha256"] == digest and data["argv"] == list(case.args),
              f"{label}: incomplete or incorrectly attributed receipt")
        status, detail = validate(case, {
            "returncode": data["exit_code"],
            "stdout": bytes.fromhex(data["output_hex"]).decode(),
            "stderr": bytes.fromhex(data["stderr_hex"]).decode(),
            "error": None,
            "timed_out": data["timed_out"],
        })
        print(f"{status}: {label}: {detail}")
        check(status in ("passed", "unavailable"), f"{label}: {detail}")


def run_debugger(cli, request, fixtures):
    cases = (
        ("tracer_status", "strict", (), 10),
        ("tracer_status", "observe", ("--observe",), 0),
        ("timing_guard", "zero-limit-strict", ("--limit-ms", "0"), 10),
        ("timing_guard", "zero-limit-observe", ("--limit-ms", "0", "--observe"), 0),
    )
    for fixture, name, argv, expected in cases:
        label = f"{fixture}/{name}"
        session = request("launch", file=str(fixtures / f"indago_anti_{fixture}"), argv=argv,
                          lifetime_ms=15000, terminate_on_expiry=True)
        common = ("--project", "fixtures", "--session", session["id"])
        terminal = False
        try:
            check(session["state"] == "stopped", f"{label}: launch did not stop: {session}")
            result = cli("runtime", "continue", *common, "--wait", "true", "--timeout-ms", "5000")
            terminal = result["state"] == "exited"
            event = result["last_event"]
            check(terminal and event["backend"] == "gdb-mi" and event["kind"] == "process_exited"
                  and event.get("exit_code") == expected, f"{label}: unexpected exit: {result}")
            history = cli("runtime", "observations", *common, "--kind", "debug_event")
            check(any(record["data"] == event for record in history["observations"]),
                  f"{label}: terminal event missing from stored evidence")
        except Exception:
            if not terminal:
                try:
                    cli("runtime", "terminate", *common, "--timeout-ms", "5000")
                except RuntimeError as error:
                    print(f"{label}: session cleanup failed: {error}")
            raise
        print(f"passed: {label}: observed and stored exit code {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("indago", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("mode", choices=("io", "debugger"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="indago-anti-runtime-") as directory:
        workspace = Path(directory) / "workspace"
        request_path = Path(directory) / "request.json"

        def cli(*command):
            result = execute([str(args.indago.resolve()), "--workspace", str(workspace), *command], 20)
            check(result["returncode"] == 0 and not result["timed_out"],
                  f"{' '.join(command)} failed: {result}")
            return json.loads(result["stdout"])

        def request(operation, **fields):
            request_path.write_text(json.dumps({"project": "fixtures", **fields}), encoding="utf-8")
            return cli("runtime", operation, "--request", str(request_path))

        cli("project", "create", "--name", "fixtures")
        test = run_io if args.mode == "io" else run_debugger
        test(cli, request, args.fixtures.resolve())


if __name__ == "__main__":
    main()
