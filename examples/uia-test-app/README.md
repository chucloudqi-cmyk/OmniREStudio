# OmniRE UIA Test App

Self-authored minimal Win32 regression sample for the WS3 UI Automation adapter. It creates a window with standard Win32 controls:
- static label (`Name:`)
- edit (`hello-uia`, automation id 201)
- button (`Invoke Me`, command id 101; clicking updates status to `status: invoked`)
- checkbox (`Enable Option`, command id 102; toggling updates status to `status: toggled`)
- status static (`status: ready`, id 203)

Build and run (Windows only):
```powershell
cargo build --release -p uia-test-app
target\release\uia-test-app.exe
```

The OmniRE guest UIA test launches this app inside an isolated Windows guest, dumps the bounded Control View tree, invokes the button/toggle pattern only with `authorized=true`, re-dumps the tree to verify `status: invoked`, and records the evidence.

