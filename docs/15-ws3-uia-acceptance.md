# WS3 UI Automation Acceptance (v2.0-beta)

## Implementation
- `crates/studio-guest/src/uia.rs`: COM `CUIAutomation8` / `IUIAutomation` Control View walker on a bounded MTA worker pool (default 2, hard max 4 threads via `OMNI_UIA_WORKER_POOL_SIZE`, clamped 1..4; bounded queue of 8 pending jobs; per-job `CoInitializeEx(MTA)` / `CoUninitialize`), default timeout 8 s, `maxDepth` default 12 (clamp 1-32), `maxNodes` default 5000 (clamp 1-20000). `uia_dump_tree` responses include `workerPool: {bounded:true, workers, maxPending}`.
- Output matches `schemas/uia-tree.v2.schema.json`: `schemaVersion: 2`, `rootHwnd`, `nodes[]` (path, controlType, name, automationId, className, boundingRect, enabled, offscreen, patterns), `truncated`, `warnings`.
- Guest agent ops: `uia_dump_tree` (read-only) and `uia_invoke` (allowlisted actions: invoke, toggle, select, expand, collapse, setValue). `uia_invoke` refuses unless `authorized=true` and `hwnd != 0`; `OMNI_UIA_DENY_ACTIONS=1` disables actions globally.
- Host capability `gui-uia`: uses `uia_dump_tree` first; returns `full_uia` only after schema validation. Timeout, COM failure or invalid schema falls back to Win32 `EnumWindows` inventory (`win32-enum-windows-fallback`, `fallback_win32_window_list`, warning recorded).
- CLI: `OmniREStudio --guest-uia-test [--app <exe>] [--json]` launches the regression app in the isolated guest and exercises dump, negative authorization, authorized invoke/toggle, and post-action re-dump verification.

## Self-authored regression sample
- `examples/uia-test-app/`: minimal Win32 window (`OmniRE UIA Test App`) with static labels, edit (automation id 201), button `Invoke Me` (101), checkbox `Enable Option` (102), status static `status: ready` (203).
- Button click sets `status: invoked`; checkbox toggle sets `status: toggled`. No third-party software is used.

## Observed results
| Check | Result |
|---|---|
| Guest UIA regression (final exe) | status=`full_uia`; 12 nodes; truncated=false; hwnd 0x5028e; button path `0/2`; checkbox path `0/3` |
| Authorization guard | unauthorized `uia_invoke` refused (`unauthorizedRefused=true`) |
| Invoke pattern | `invokeOk=true`; re-dump shows `status: invoked` |
| Toggle pattern | `toggleOk=true`; re-dump shows `status: toggled` |
| Invalid hwnd fallback (0xdeadbeef) | `win32-enum-windows-fallback` / `fallback_win32_window_list`; warning records ElementFromHandle failure |
| Truncation: maxDepth=1 | 7 nodes; `truncated=true`; warning `maxDepth 1 reached` |
| Truncation: maxNodes=2 | 2 nodes; `truncated=true`; warning `maxNodes 2 reached` |
| Host-side COM UIA regression | 12 nodes; patterns include Invoke/Toggle/Value/ExpandCollapse; unauthorized refused; invoke/toggle state transitions verified |
| Bounded UIA worker pool | `cargo test -p studio-guest uia`: 5/5 pass — pool size clamped 1..4, 8-job pending cap, timeout cancels queued work / keeps occupied slot bounded / recovers without spawning threads |

Local distribution evidence: `docs/evidence/ws3-uia/` (uia-test-report.json, initial/after-invoke/after-toggle trees, log, fallback window list + summary).

## Honest limitations
- Control View traversal only (no Raw View or Content View); no UIA event subscription or caching.
- Actions are limited to an allowlist and require explicit `authorized=true`; this build targets authorized test windows only.
- Bounded COM worker pool (M3): timeout bounds the caller wait; queued jobs that have not started are cancelled and removed from the queue, while a job already inside a hung COM call keeps its fixed worker slot occupied until the COM call returns or the process exits. No new threads are spawned on timeout; a saturated pool rejects with `uia_worker_pool_exhausted`. Regression tests: `uia_worker_pool_size_is_hard_bounded`, `uia_pool_bounds_queue_and_rejects_when_saturated`, `uia_pool_timeout_keeps_slot_bounded_and_recovers_without_spawning`.
- Notepad/WPF regression runs remain follow-up validation; the current acceptance gate uses the self-authored Win32 sample.

