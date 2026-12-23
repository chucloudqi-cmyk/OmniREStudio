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
    ap.add_argument("--js", default=os.path.join(HERE, "render_d2d_trace.js"))
    ap.add_argument("--device-id", default=None, help="Explicit Frida device id/type; local device is never selected implicitly")
    ap.add_argument("--remote", default=None, help="Explicit Frida remote device address (host:port)")
    ap.add_argument("--allow-local-device", action="store_true", help="Explicit opt-in to frida.get_local_device() for legacy host-local tracing")
    a = ap.parse_args()

    report = {
        "schemaVersion": 1,
        "status": "error",
        "api": "direct2d",
        "fridaVersion": None,
        "target": os.path.abspath(a.target),
        "targetSha256": None,
        "pid": None,
        "framesRequested": a.frames,
        "framesObserved": 0,
        "hookedFunctions": [],
        "factory": None,
        "device": None,
        "renderTarget": None,
        "renderTargets": [],
        "brushes": [],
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
        if a.remote:
            device_selection = "remote"
            device = frida.get_device_manager().add_remote_device(a.remote)
        elif a.device_id:
            device_selection = "device-id"
            device = frida.get_device(a.device_id)
        elif a.allow_local_device:
            device_selection = "legacy-allow-local-device"
            device = frida.get_local_device()
        else:
            raise RuntimeError(
                "NO_FRIDA_DEVICE: implicit frida.get_local_device() was removed; guest render is the default path "
                "(OmniREStudio --guest-render-m2 or --guest-action render-capture). For legacy host-local tracing, "
                "pass --device-id <id>, --remote <host:port>, or explicitly --allow-local-device."
            )
        report["deviceSelection"] = device_selection
        report["deviceId"] = getattr(device, "id", None)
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
            elif t == "target":
                if p.get("renderTarget"):
                    report["renderTarget"] = p.get("renderTarget")
                if p.get("renderTargets"):
                    report["renderTargets"] = p.get("renderTargets")
            elif t == "trace-event":
                ev = p.get("event") or {}
                report["events"].append(ev)
                ev_name = ev.get("event")
                if ev_name == "D2D1CreateFactory":
                    report["factory"] = {"pointer": ev.get("factory"), "factoryType": ev.get("factoryType"), "hr": ev.get("hr")}
                elif ev_name in ("D2D1CreateDevice", "ID2D1Device::CreateDeviceContext"):
                    report["device"] = {"event": ev_name, "pointer": ev.get("device") or ev.get("renderTarget"), "hr": ev.get("hr")}
                elif ev_name == "ID2D1Factory::CreateHwndRenderTarget" and ev.get("hr") == 0:
                    report["renderTarget"] = {
                        "kind": ev.get("renderTargetKind") or "ID2D1HwndRenderTarget",
                        "pointer": ev.get("renderTarget"),
                        "hwnd": ev.get("hwnd"),
                        "width": ev.get("width"),
                        "height": ev.get("height"),
                        "presentOptions": ev.get("presentOptions"),
                        "pixelFormat": ev.get("pixelFormat"),
                        "alphaMode": ev.get("alphaMode"),
                        "dpiX": ev.get("dpiX"),
                        "dpiY": ev.get("dpiY"),
                    }
                    entry = {"kind": report["renderTarget"]["kind"], "pointer": ev.get("renderTarget")}
                    if not any(x.get("pointer") == entry["pointer"] for x in report["renderTargets"]):
                        report["renderTargets"].append(entry)
                elif ev_name in ("ID2D1Factory::CreateWicBitmapRenderTarget", "ID2D1Factory::CreateDxgiSurfaceRenderTarget", "ID2D1Factory::CreateDCRenderTarget", "ID2D1Device::CreateDeviceContext", "D2D1CreateDeviceContext") and ev.get("hr") == 0 and ev.get("renderTarget"):
                    entry = {"kind": ev.get("renderTargetKind"), "pointer": ev.get("renderTarget")}
                    if not any(x.get("pointer") == entry["pointer"] for x in report["renderTargets"]):
                        report["renderTargets"].append(entry)
                    if report["renderTarget"] is None:
                        report["renderTarget"] = {"kind": entry["kind"], "pointer": entry["pointer"], "pixelFormat": ev.get("pixelFormat"), "alphaMode": ev.get("alphaMode"), "dpiX": ev.get("dpiX"), "dpiY": ev.get("dpiY")}
                if ev_name == "CreateSolidColorBrush" and ev.get("hr") == 0 and ev.get("brush") and ev.get("brush") != "0x0":
                    if not any(x.get("pointer") == ev.get("brush") for x in report["brushes"]):
                        report["brushes"].append({"pointer": ev.get("brush"), "color": ev.get("color")})
        report["framesObserved"] = sum(1 for e in report["events"] if e.get("event") == "EndDraw")
        if report["framesObserved"] == 0:
            report["framesObserved"] = sum(1 for e in report["events"] if e.get("event") == "BeginDraw")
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
    draws = sum(1 for e in report.get("events") or [] if e.get("event") in ("FillRectangle", "DrawRectangle", "FillEllipse", "DrawBitmap", "DrawImage"))
    print(json.dumps({
        "status": report.get("status"),
        "api": report.get("api"),
        "fridaVersion": report.get("fridaVersion"),
        "pid": report.get("pid"),
        "events": len(report.get("events") or []),
        "framesObserved": report.get("framesObserved"),
        "drawEvents": draws,
        "beginDraw": sum(1 for e in report.get("events") or [] if e.get("event") == "BeginDraw"),
        "endDraw": sum(1 for e in report.get("events") or [] if e.get("event") == "EndDraw"),
        "clears": sum(1 for e in report.get("events") or [] if e.get("event") == "Clear"),
        "hookedFunctions": len(report.get("hookedFunctions") or []),
        "errors": report.get("errors"),
    }, ensure_ascii=False))
    return 0 if report.get("status") == "captured" else 2

if __name__ == "__main__":
    sys.exit(main())
