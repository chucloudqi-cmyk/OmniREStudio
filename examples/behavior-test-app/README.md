# behavior-test-app (WS4 benign target)

Self-authored, dependency-free CLI used only as a benign regression target for OmniRE's WS4 behavior-spec and clean-room differential pipeline. It is not malware and performs no network, registry or OS integration work; all state lives in `<work-dir>/ledger.txt`.

```powershell
cargo build --release -p behavior-test-app
.\target\release\behavior-test-app.exe --work-dir .\tmp-ledger put alpha 5
.\target\release\behavior-test-app.exe --work-dir .\tmp-ledger add alpha 3
.\target\release\behavior-test-app.exe --work-dir .\tmp-ledger dump
```

Commands: `init`, `put <key> <int>`, `add <key> <int>`, `get <key>`, `del <key>`, `sum`, `dump`. Invalid usage exits 2 with `ERR ...` on stderr. Integer values are restricted to `-9999..=9999`; keys are lowercase ASCII `[a-z0-9_-]{1,32}`.
