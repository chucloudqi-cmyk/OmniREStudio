#!/usr/bin/env python3
"""M3 evidence harness: two independent llama-server processes serving real
concurrent inference requests on loopback.

This script launches two local llama.cpp server instances against the same
GGUF model, waits for both /health endpoints, releases two chat-completion
requests through a barrier, records wall-clock overlap plus token/timing
metadata, then tears both processes down and verifies that neither PID
remains. Binary and model weights are never copied into the repository; the
JSON record stores only paths, sizes and SHA-256 digests.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LLAMA = Path(r"D:\AI WORK\omni-studio\dist\OmniREStudio_final\runtime\llama\llama-server.exe")
DEFAULT_MODEL = Path(r"D:\AI WORK\omni-studio\dist\OmniREStudio_final\runtime\models\qwen2.5-coder-1.5b-instruct-q4_k_m.gguf")
DEFAULT_OUT = REPO_ROOT / "docs" / "evidence" / "m3-workbench" / "dual-llama-concurrent-inference.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z")


def epoch_ms() -> float:
    return time.time() * 1000.0


def pick_ports(count: int, start: int = 18091, end: int = 18200) -> list[int]:
    ports: list[int] = []
    for port in range(start, end + 1):
        if len(ports) == count:
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            ports.append(port)
        except OSError:
            pass
        finally:
            s.close()
    if len(ports) != count:
        raise RuntimeError(f"could not find {count} free loopback ports in {start}-{end}")
    return ports


def http_get(url: str, timeout: float = 2.0) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:  # connection refused while loading
        return 0, str(e).encode("utf-8", "replace")


def http_post_json(url: str, payload: dict, timeout: float) -> tuple[int, bytes, str | None]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(), f"HTTP {e.code}"
    except Exception as e:
        return 0, b"", f"{type(e).__name__}: {e}"


def wait_health(port: int, proc: subprocess.Popen, timeout_s: float, log_path: Path) -> dict:
    url = f"http://127.0.0.1:{port}/health"
    t0 = time.monotonic()
    last_status = None
    last_body = b""
    while time.monotonic() - t0 < timeout_s:
        if proc.poll() is not None:
            tail = ""
            try:
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-1200:]
            except OSError:
                pass
            raise RuntimeError(f"llama-server pid={proc.pid} exited rc={proc.returncode} before /health became ready; log tail: {tail}")
        status, body = http_get(url, timeout=2.0)
        last_status, last_body = status, body
        if status == 200:
            return {"ready": True, "readyMs": round((time.monotonic() - t0) * 1000.0, 1), "status": status, "body": body.decode("utf-8", "replace")[:200]}
        time.sleep(0.25)
    raise RuntimeError(f"llama-server pid={proc.pid} not healthy within {timeout_s}s (last http={last_status}, body={last_body[:200]!r})")


def process_snapshot(pids: list[int]) -> list[dict]:
    out: list[dict] = []
    try:
        r = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            cols = [c.strip().strip('"') for c in line.split('","')]
            if len(cols) >= 5:
                cols[0] = cols[0].lstrip('"')
                cols[-1] = cols[-1].rstrip('"')
                try:
                    pid = int(cols[1])
                except ValueError:
                    continue
                if pid in pids:
                    out.append({"pid": pid, "image": cols[0], "session": cols[2], "memUsage": cols[4]})
    except Exception as e:
        out.append({"error": f"tasklist failed: {e}"})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--llama-server", type=Path, default=DEFAULT_LLAMA)
    ap.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--ports", default="auto", help="'auto' or two comma-separated loopback ports")
    ap.add_argument("--max-tokens", type=int, default=64)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--ctx-size", type=int, default=2048)
    ap.add_argument("--ready-timeout", type=float, default=120.0)
    ap.add_argument("--request-timeout", type=float, default=120.0)
    ap.add_argument("--keep-work-dir", action="store_true")
    args = ap.parse_args()

    exe = args.llama_server.resolve()
    model = args.model.resolve()
    if not exe.is_file():
        print(f"llama-server not found: {exe}", file=sys.stderr)
        return 2
    if not model.is_file():
        print(f"model not found: {model}", file=sys.stderr)
        return 2
    if args.ports == "auto":
        ports = pick_ports(2)
    else:
        ports = [int(x) for x in args.ports.split(",")]
        if len(ports) != 2:
            print("--ports must be 'auto' or two comma-separated ports", file=sys.stderr)
            return 2

    work_dir = Path(tempfile.mkdtemp(prefix="omni-dual-llama-"))
    stamp = utc_now()
    print(f"[dual-llama] work_dir={work_dir} ports={ports}")

    version_proc = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=15)
    version_text = (version_proc.stdout + version_proc.stderr).strip()
    version_line = next((l.strip() for l in version_text.splitlines() if l.strip().lower().startswith("version:")), version_text.splitlines()[0] if version_text else "unknown")
    exe_sha = sha256_file(exe)
    model_sha = sha256_file(model)
    model_size = model.stat().st_size

    # Stream model digest first while nothing is running, then launch both servers.
    record: dict = {
        "schema": "dual-llama-concurrent-smoke/v1",
        "status": "failed",
        "generatedAt": stamp,
        "purpose": "Real concurrent inference through two independent loopback llama-server processes to validate the local dual-model runtime lane; this is not a performance benchmark.",
        "llamaServer": {
            "path": str(exe),
            "sizeBytes": exe.stat().st_size,
            "sha256": exe_sha,
            "version": version_line,
        },
        "model": {
            "path": str(model),
            "sizeBytes": model_size,
            "sha256": model_sha,
            "sharedByProcesses": True,
        },
        "serverArgsCommon": {
            "host": "127.0.0.1",
            "ctxSize": args.ctx_size,
            "threads": args.threads,
            "gpuLayers": 0,
            "maxTokens": args.max_tokens,
        },
        "servers": [],
        "requests": [],
        "cleanup": {},
        "limitations": [
            "Two independent processes on one host; this validates process-level concurrency and API responsiveness, not VRAM capacity or GPU throughput (gpu-layers=0 forced).",
            "Wall-clock overlap is measured from client request start/end timestamps; server-side scheduling details are not independently instrumented.",
            "Model weights and binaries are referenced by path/digest only and are not committed.",
        ],
    }
    cleanup: dict = {}
    error_text: str | None = None
    servers: list[dict] = []
    procs: list[subprocess.Popen] = []
    log_handles = []
    try:
        for idx, port in enumerate(ports):
            log_path = work_dir / f"llama-server-{idx + 1}.log"
            log_f = log_path.open("wb")
            log_handles.append(log_f)
            cmd = [
                str(exe),
                "--host", "127.0.0.1",
                "--port", str(port),
                "--model", str(model),
                "--ctx-size", str(args.ctx_size),
                "--threads", str(args.threads),
                "--gpu-layers", "0",
            ]
            proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            procs.append(proc)
            servers.append({
                "label": "alpha" if idx == 0 else "beta",
                "pid": proc.pid,
                "port": port,
                "baseUrl": f"http://127.0.0.1:{port}",
                "command": cmd,
                "logPath": str(log_path),
            })
            print(f"[dual-llama] launched {servers[-1]['label']} pid={proc.pid} port={port}")

        # Wait for both /health endpoints (sequential polling is fine; both processes load concurrently).
        healths = []
        for srv, proc in zip(servers, procs):
            h = wait_health(srv["port"], proc, args.ready_timeout, Path(srv["logPath"]))
            healths.append(h)
            print(f"[dual-llama] {srv['label']} ready in {h['readyMs']} ms")

        models_info = []
        for srv in servers:
            st, body = http_get(srv["baseUrl"] + "/v1/models", timeout=5.0)
            models_info.append({"status": st, "body": body.decode("utf-8", "replace")[:800]})

        prompts = [
            "Reply with exactly one short line beginning ALPHA-OK: then one sentence about offline binary triage.",
            "Reply with exactly one short line beginning BETA-OK: then one sentence about portable evidence reports.",
        ]
        results: list[dict] = [{} for _ in range(2)]
        barrier = threading.Barrier(2)
        release_ts: dict[str, float] = {}

        def worker(idx: int) -> None:
            srv = servers[idx]
            payload = {
                "model": "local",
                "messages": [{"role": "user", "content": prompts[idx]}],
                "max_tokens": args.max_tokens,
                "temperature": 0.0,
                "seed": 42 + idx,
                "stream": False,
                "cache_prompt": False,
            }
            payload_bytes = json.dumps(payload).encode("utf-8")
            url = srv["baseUrl"] + "/v1/chat/completions"
            try:
                barrier.wait(timeout=15.0)
            except Exception as e:
                results[idx] = {"error": f"barrier: {e}"}
                return
            release_ts[srv["label"]] = epoch_ms()
            t_start_wall = epoch_ms()
            t_start_mono = time.monotonic()
            status, body, err = http_post_json(url, payload, args.request_timeout)
            elapsed_ms = round((time.monotonic() - t_start_mono) * 1000.0, 1)
            t_end_wall = epoch_ms()
            rec = {
                "server": srv["label"],
                "pid": srv["pid"],
                "port": srv["port"],
                "url": url,
                "request": payload,
                "httpStatus": status,
                "error": err,
                "startEpochMs": t_start_wall,
                "endEpochMs": t_end_wall,
                "elapsedMs": elapsed_ms,
                "responseBytes": len(body),
                "responseSha256": sha256_bytes(body),
            }
            if body:
                try:
                    j = json.loads(body.decode("utf-8"))
                    choice = (j.get("choices") or [{}])[0]
                    msg = choice.get("message") or {}
                    content = msg.get("content", "")
                    rec["content"] = content[:500]
                    rec["contentSha256"] = sha256_bytes(content.encode("utf-8"))
                    rec["finishReason"] = choice.get("finish_reason")
                    rec["usage"] = j.get("usage")
                    timings = j.get("timings")
                    if isinstance(timings, dict):
                        rec["timings"] = {
                            k: timings.get(k)
                            for k in ("prompt_n", "predicted_n", "prompt_ms", "predicted_ms", "prompt_per_second", "predicted_per_second")
                            if k in timings
                        }
                    rec["modelReported"] = j.get("model")
                except Exception as e:
                    rec["parseError"] = str(e)
                    rec["bodyPreview"] = body.decode("utf-8", "replace")[:400]
            results[idx] = rec

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(2)]
        overall_t0 = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=args.request_timeout + 20.0)
        overall_elapsed_ms = round((time.monotonic() - overall_t0) * 1000.0, 1)
        snapshots = process_snapshot([p.pid for p in procs])
        for srv, h, snap in zip(servers, healths, snapshots):
            srv["health"] = h
            srv["processSnapshotWhileRunning"] = snap

        ok_results = [r for r in results if r.get("httpStatus") == 200 and str(r.get("content", "")).strip()]
        overlap = False
        overlap_ms = 0.0
        if len(ok_results) == 2:
            starts = [r["startEpochMs"] for r in ok_results]
            ends = [r["endEpochMs"] for r in ok_results]
            overlap = max(starts) < min(ends)
            overlap_ms = max(0.0, min(ends) - max(starts))

        record.update({
            "workDir": str(work_dir),
            "servers": servers,
            "modelsEndpoint": models_info,
            "requests": results,
            "concurrency": {
                "barrierReleasedEpochMs": release_ts,
                "wallClockOverlap": overlap,
                "overlapMs": round(overlap_ms, 1),
                "totalWallMs": overall_elapsed_ms,
            },
        })
        record["_requestSuccess"] = len(ok_results) == 2
    except Exception as exc:
        error_text = f"{type(exc).__name__}: {exc}"
    finally:
        cleanup.update({"terminated": [], "killed": [], "errors": []})
        for srv, proc in zip(servers, procs):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    cleanup["terminated"].append(proc.pid)
                except Exception as e:
                    cleanup["errors"].append(f"terminate pid {proc.pid}: {e}")
        deadline = time.monotonic() + 8.0
        for proc in procs:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    cleanup["killed"].append(proc.pid)
                    proc.wait(timeout=3.0)
                except Exception as e:
                    cleanup["errors"].append(f"kill pid {proc.pid}: {e}")
        for fh in log_handles:
            try:
                fh.close()
            except Exception:
                pass
        # Check residual processes by PID and by executable name.
        residual: list[dict] = []
        for proc in procs:
            try:
                r = subprocess.run(["tasklist", "/FI", f"PID eq {proc.pid}", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=10)
                if str(proc.pid) in r.stdout:
                    residual.append({"pid": proc.pid, "tasklist": r.stdout.strip()})
            except Exception as e:
                cleanup["errors"].append(f"residual check pid {proc.pid}: {e}")
        try:
            r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq llama-server.exe", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=10)
            other_llama = [l for l in r.stdout.splitlines() if "llama-server.exe" in l.lower()]
            cleanup["otherLlamaServerProcessesVisible"] = other_llama
        except Exception as e:
            other_llama = []
            cleanup["errors"].append(f"tasklist llama-server.exe: {e}")
        cleanup["exitCodes"] = [p.poll() for p in procs]
        cleanup["residualPids"] = [x["pid"] for x in residual]
        cleanup["residualDetails"] = residual
        cleanup["allExited"] = all(p.poll() is not None for p in procs) and not residual
        cleanup["workDir"] = str(work_dir)
        cleanup["logsRemoved"] = False
        if not args.keep_work_dir and cleanup["allExited"]:
            try:
                import shutil
                shutil.rmtree(work_dir, ignore_errors=True)
                cleanup["logsRemoved"] = not work_dir.exists()
            except Exception as e:
                cleanup["errors"].append(f"remove work dir: {e}")

    record.pop("_requestSuccess", None)
    record["cleanup"] = cleanup
    if error_text:
        record["error"] = error_text
    confirmed = (
        error_text is None
        and record.get("concurrency", {}).get("wallClockOverlap") is True
        and len([r for r in record.get("requests", []) if r.get("httpStatus") == 200 and str(r.get("content", "")).strip()]) == 2
        and cleanup.get("allExited") is True
    )
    record["status"] = "confirmed" if confirmed else "failed"
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[dual-llama] status={record['status']} overlap={record.get('concurrency', {}).get('wallClockOverlap')} overlapMs={record.get('concurrency', {}).get('overlapMs')} cleanupAllExited={cleanup.get('allExited')} out={out}")
    if error_text:
        print(f"[dual-llama] error={error_text}", file=sys.stderr)
    return 0 if confirmed else 1


if __name__ == "__main__":
    sys.exit(main())
