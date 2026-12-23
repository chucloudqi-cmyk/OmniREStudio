import argparse, datetime, hashlib, json, os, sys, threading, time, traceback

HERE = os.path.dirname(os.path.abspath(__file__))

def locate_pylibs():
    cands = [
        os.environ.get("OMNI_FRIDA_PYLIBS"),
        os.path.join(HERE, "pylibs"),
        os.path.join(os.path.dirname(HERE), "pylibs"),
        os.path.join(os.path.dirname(os.path.dirname(HERE)), "target", "frida-py"),
        os.path.join(os.path.dirname(HERE), "frida-py"),
    ]
    for c in cands:
        if c and os.path.isdir(os.path.join(c, "frida")):
            return c
    return None

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--frames", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--out", required=True)
    ap.add_argument("--js", default=os.path.join(HERE, "render_d3d11_trace.js"))
    a = ap.parse_args()

    report = {
        "schemaVersion": 1,
        "status": "error",
        "fridaVersion": None,
        "target": os.path.abspath(a.target),
        "targetSha256": None,
        "pid": None,
        "framesRequested": a.frames,
        "framesObserved": 0,
        "hookedFunctions": [],
        "device": None,
        "swapchainDesc": None,
        "shaders": [],
        "events": [],
        "errors": [],
        "capturedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    started = time.time()
    device = None
    pid = None
    session = None
    messages = []
    try:
        pylibs = locate_pylibs()
        if pylibs:
            sys.path.insert(0, pylibs)
        import frida
        report["fridaVersion"] = frida.__version__
        report["targetSha256"] = sha256_file(a.target)
        js = open(a.js, "r", encoding="utf-8").read()
        device = frida.get_local_device()
        argv = [os.path.abspath(a.target)] + (["--frames", str(a.frames)] if a.frames > 0 else [])
        cwd = os.path.dirname(os.path.abspath(a.target))
        try:
            pid = device.spawn(argv, cwd=cwd)
        except TypeError:
            pid = device.spawn(argv)
        report["pid"] = pid
        session = device.attach(pid)
        done = threading.Event()
        def on_message(m, data):
            messages.append(m)
        def on_detached(*args):
            done.set()
        script = session.create_script(js)
        script.on("message", on_message)
        session.on("detached", on_detached)
        script.load()
        time.sleep(0.05)
        device.resume(pid)
        done.wait(a.timeout)
        time.sleep(0.25)
        for m in list(messages):
            if not isinstance(m, dict):
                continue
            if m.get("type") == "error":
                report["errors"].append(m.get("stack") or m.get("description") or str(m))
                continue
            p = m.get("payload") or {}
            t = p.get("type")
            if t == "ready":
                report["hookedFunctions"] = p.get("hookedFunctions") or []
                if p.get("error"):
                    report["errors"].append(p["error"])
            elif t == "hooks":
                report["hookedFunctions"] = p.get("hookedFunctions") or report["hookedFunctions"]
            elif t == "trace-event":
                ev = p.get("event") or {}
                report["events"].append(ev)
                ev_name = ev.get("event")
                if ev_name in ("D3D11CreateDeviceAndSwapChain", "D3D11CreateDevice"):
                    info = {"event": ev_name, "driverType": ev.get("driverType"), "featureLevel": ev.get("featureLevel"), "flags": ev.get("flags")}
                    if ev.get("swapchain"):
                        report["swapchainDesc"] = ev.get("swapchain")
                        info["swapchain"] = ev.get("swapchain")
                    report["device"] = info
                sh = ev.get("shader")
                if isinstance(sh, dict) and sh.get("id") and sh.get("stage") in ("vs", "ps") and ev_name in ("CreateVertexShader", "CreatePixelShader"):
                    if not any(x.get("id") == sh.get("id") for x in report["shaders"]):
                        report["shaders"].append(sh)
        report["framesObserved"] = sum(1 for e in report["events"] if e.get("event") == "Present")
        report["captureDurationMs"] = int((time.time() - started) * 1000)
        report["status"] = "captured" if report["events"] else "no_events"
    except Exception as e:
        report["errors"].append(str(e))
        report["trace"] = traceback.format_exc()[-1500:]
    finally:
        try:
            if session:
                session.detach()
        except Exception:
            pass
        try:
            if device and pid:
                device.kill(pid)
        except Exception:
            pass
        try:
            with open(a.out, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
        except Exception as e:
            print("failed to write report: %s" % e, file=sys.stderr)
    draw_count = sum(1 for e in report.get("events") or [] if str(e.get("event", "")).startswith("Draw"))
    print(json.dumps({
        "status": report.get("status"),
        "fridaVersion": report.get("fridaVersion"),
        "pid": report.get("pid"),
        "events": len(report.get("events") or []),
        "framesObserved": report.get("framesObserved"),
        "drawEvents": draw_count,
        "shaders": len(report.get("shaders") or []),
        "hookedFunctions": len(report.get("hookedFunctions") or []),
        "errors": report.get("errors"),
    }, ensure_ascii=False))
    return 0 if report.get("status") == "captured" else 2

if __name__ == "__main__":
    sys.exit(main())
