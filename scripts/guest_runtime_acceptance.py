#!/usr/bin/env python3
"""Sequential live acceptance driver for OmniRE Studio WS8 runtime transport.

Each run boots a fresh-snapshot Windows guest (QEMU -snapshot), delivers only the guest runtime
agent on a disposable FAT disk, and exercises hello/ping/echo/heartbeat/shutdown. After every run
it verifies the report invariants (fresh snapshot, no token/launch-file on disk, zero residual
qemu-system-x86_64.exe / frida-server.exe on the host) and writes aggregated evidence JSON.
"""
import argparse
import csv
import io
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tasklist_processes():
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20)
    except Exception:
        return []
    rows = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line.startswith('"'):
            continue
        try:
            cols = next(csv.reader(io.StringIO(line)))
        except Exception:
            continue
        if len(cols) >= 2:
            try:
                rows.append((cols[0], int(cols[1])))
            except ValueError:
                pass
    return rows


def residual_host_processes():
    rows = tasklist_processes()
    qemu = [pid for name, pid in rows if "qemu-system-x86_64" in name.lower()]
    frida = [pid for name, pid in rows if "frida-server" in name.lower()]
    return qemu, frida


def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def parse_json_stdout(text):
    text = text.strip()
    if not text:
        raise ValueError("empty stdout")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start:end + 1])
        raise


def check_report(report, host_residual_qemu, host_residual_frida, transport):
    failures = []
    if report.get("status") != "confirmed":
        failures.append(f"status={report.get('status')}")
    if report.get("freshSnapshot") is not True:
        failures.append("freshSnapshot is not true")
    if report.get("tokenPersisted") is not False:
        failures.append("tokenPersisted is not false")
    entries = report.get("payloadDiskEntries") or []
    joined = " ".join(str(e).lower() for e in entries)
    if any(k in joined for k in ("token", "frida.cmd", "frida-server")):
        failures.append(f"token/frida launch file present in payload disk entries: {entries}")
    if report.get("residualQemuProcesses") != 0:
        failures.append(f"report residualQemuProcesses={report.get('residualQemuProcesses')}")
    if report.get("residualFridaProcesses") != 0:
        failures.append(f"report residualFridaProcesses={report.get('residualFridaProcesses')}")
    if host_residual_qemu:
        failures.append(f"host qemu-system-x86_64.exe still present pids={host_residual_qemu}")
    if host_residual_frida:
        failures.append(f"host frida-server.exe still present pids={host_residual_frida}")
    for key in ("bootReady", "pingOk", "echoOk", "heartbeatOk", "shutdownOk"):
        if report.get(key) is not True:
            failures.append(f"{key} is not true")
    if report.get("helloProtocolVersion") != 1:
        failures.append(f"helloProtocolVersion={report.get('helloProtocolVersion')}")
    expected_transport = "com2-fallback" if transport == "com2" else "virtio-serial"
    if report.get("transport") != expected_transport:
        failures.append(f"transport={report.get('transport')} expected {expected_transport}")
    echo_bytes = report.get("echoBytes") or 0
    echo_mode = report.get("echoMode")
    if transport == "com2" and echo_bytes > 4096 and echo_mode != "chunked-ack":
        failures.append(f"COM2 large echo must use chunked-ack mode, got echoMode={echo_mode}")
    return failures


def main():
    ap = argparse.ArgumentParser(description="OmniRE Studio WS8 runtime live acceptance driver")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--agent-exe", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--transport", choices=["com2", "virtio"], default="com2")
    ap.add_argument("--qemu-path", default=os.environ.get("OMNI_QEMU_PATH", ""))
    ap.add_argument("--accel", default="whpx")
    ap.add_argument("--memory-mb", type=int, default=4096)
    ap.add_argument("--echo-bytes", type=int, default=65536)
    ap.add_argument("--boot-timeout", type=int, default=180)
    ap.add_argument("--run-timeout", type=int, default=360)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    os.makedirs(args.work_dir, exist_ok=True)
    progress_path = os.path.join(args.out_dir, "acceptance-progress.json")
    report_path = os.path.join(args.out_dir, "acceptance-report.json")
    started = time.time()
    runs = []
    passed = 0
    status = "running"
    error = None

    for index in range(1, args.runs + 1):
        run_dir = os.path.join(args.work_dir, f"run-{index:02d}")
        shutil.rmtree(run_dir, ignore_errors=True)
        os.makedirs(run_dir, exist_ok=True)
        cmd = [
            args.exe, "--guest-runtime-selftest", args.image,
            "--agent-exe", args.agent_exe,
            "--data-dir", run_dir,
            "--accel", args.accel,
            "--memory-mb", str(args.memory_mb),
            "--echo-bytes", str(args.echo_bytes),
            "--boot-timeout", str(args.boot_timeout),
            "--json",
        ]
        if args.transport == "virtio":
            cmd.append("--virtio")
        env = os.environ.copy()
        if args.qemu_path:
            env["OMNI_QEMU_PATH"] = args.qemu_path

        write_json(progress_path, {
            "status": "running", "runs": args.runs, "completed": index - 1, "passed": passed,
            "currentRun": index, "transport": args.transport, "updatedAt": utc_now(),
        })
        print(f"[{utc_now()}] RUN {index}/{args.runs} start transport={args.transport}", flush=True)
        t0 = time.time()
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=args.run_timeout)
            rc = proc.returncode
            stdout = proc.stdout
            stderr = proc.stderr
        except subprocess.TimeoutExpired as exc:
            rc = 124
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        duration_ms = int((time.time() - t0) * 1000)
        time.sleep(0.6)
        host_qemu, host_frida = residual_host_processes()
        record = {
            "run": index,
            "transport": args.transport,
            "exitCode": rc,
            "durationMs": duration_ms,
            "startedAt": utc_now(),
            "hostResidualQemuPids": host_qemu,
            "hostResidualFridaPids": host_frida,
            "stderrTail": stderr[-1200:],
        }
        report = None
        try:
            report = parse_json_stdout(stdout)
            record["report"] = report
            failures = check_report(report, host_qemu, host_frida, args.transport)
        except Exception as exc:
            failures = [f"parse/output failure: {exc}"]
        if rc != 0:
            failures.append(f"exitCode={rc}")
        record["failures"] = failures
        record["passed"] = len(failures) == 0
        if record["passed"]:
            passed += 1
        runs.append(record)
        run_file = os.path.join(args.out_dir, f"{args.transport}-run-{index:02d}.json")
        write_json(run_file, record)
        echo_ms = report.get("echoDurationMs") if isinstance(report, dict) else None
        print(f"[{utc_now()}] RUN {index}/{args.runs} {'PASS' if record['passed'] else 'FAIL'} rc={rc} dur={duration_ms}ms echo={echo_ms}ms hostResidualQemu={host_qemu} hostResidualFrida={host_frida}", flush=True)
        if failures:
            print(f"  failures: {failures}", flush=True)
            if stderr.strip():
                print(f"  stderr: {stderr.strip()[-800:]}", flush=True)
            status = "failed"
            error = f"run {index} failed: {failures}"
            break

    completed = len(runs)
    if status != "failed":
        status = "confirmed" if completed == args.runs and passed == args.runs else "failed"
        if status != "confirmed":
            error = f"only {passed}/{args.runs} runs passed"
    echo_values = [r["report"]["echoDurationMs"] for r in runs if isinstance(r.get("report"), dict) and "echoDurationMs" in r["report"]]
    durations = [r["durationMs"] for r in runs]
    summary = {
        "schemaVersion": 1,
        "acceptance": f"{args.transport}-{args.runs}of{args.runs}-fresh-snapshot",
        "transport": args.transport,
        "status": status,
        "runsPlanned": args.runs,
        "runsCompleted": completed,
        "runsPassed": passed,
        "freshSnapshot": all(isinstance(r.get("report"), dict) and r["report"].get("freshSnapshot") is True for r in runs) and completed == args.runs,
        "tokenPersisted": any(isinstance(r.get("report"), dict) and r["report"].get("tokenPersisted") is not False for r in runs),
        "residualQemuProcessesMax": max([len(r.get("hostResidualQemuPids", [])) for r in runs] + [0]),
        "residualFridaProcessesMax": max([len(r.get("hostResidualFridaPids", [])) for r in runs] + [0]),
        "echoBytes": args.echo_bytes,
        "echoMode": "chunked-ack" if args.transport == "com2" and args.echo_bytes > 4096 else "single-frame",
        "echoDurationMs": {
            "min": min(echo_values) if echo_values else None,
            "median": int(statistics.median(echo_values)) if echo_values else None,
            "max": max(echo_values) if echo_values else None,
            "values": echo_values,
        },
        "runDurationMs": {
            "min": min(durations) if durations else None,
            "median": int(statistics.median(durations)) if durations else None,
            "max": max(durations) if durations else None,
            "values": durations,
        },
        "totalDurationMs": int((time.time() - started) * 1000),
        "error": error,
        "runs": runs,
        "limitations": [
            "Each run uses QEMU -snapshot with a disposable disk containing only omni-guest-agent.exe; the base qcow2 is not modified.",
            "Runtime server currently exposes hello/ping/echo/heartbeat/shutdown only; Frida tunnel/spawn/attach is not yet wired over WS8.",
            "COM2 throughput is lower than virtio-serial; full 16 MiB payload transfer is not part of this acceptance run.",
        ],
        "finishedAt": utc_now(),
    }
    write_json(report_path, summary)
    write_json(progress_path, {
        "status": status, "runs": args.runs, "completed": completed, "passed": passed,
        "currentRun": completed, "transport": args.transport, "updatedAt": utc_now(),
        "report": report_path,
    })
    print(f"[{utc_now()}] ACCEPTANCE {status}: {passed}/{args.runs} transport={args.transport}", flush=True)
    return 0 if status == "confirmed" else 1


if __name__ == "__main__":
    sys.exit(main())
