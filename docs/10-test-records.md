# Test Records

| Test | Result |
|---|---|
| `cargo test --release --workspace` | 35 passed / 0 failed |
| Static analysis (`--analyze`) | exit 0; 8 claims, 5 evidence, 4 unknowns |
| Built-in knowledge seeds | 68 entries / 30 categories |
| Knowledge `--record-sample` | entries 69, runtime 1, verified-behavior 1 |
| Linux TCG guest selftest | 7/7; QMP snapshot rollback verified |
| Slim Windows guest probe | 6/6; 96 processes, 37 windows, GDI capture OK |
| Windows sample loop | captured; process/window inventory and desktop GDI frame |
| Frida manual diagnostic | 796 API calls, 9 distinct APIs with arguments/returns; categories mapped Detected -> Confirmed |
| UI Automation guest regression (`--guest-uia-test`) | full_uia: 12 nodes, truncated=false, button 0/2 + checkbox 0/3; unauthorized invoke refused; authorized invoke -> `status: invoked`; toggle -> `status: toggled` |
| UI Automation fallback (invalid hwnd 0xdeadbeef) | fallback_win32_window_list via win32-enum-windows-fallback; raw window list artifact recorded |
| UIA truncation bounds (host regression) | maxDepth=1 -> 7 nodes, truncated=true; maxNodes=2 -> 2 nodes, truncated=true |
| Render capture L1 (guest `dxgi-duplication`) | frame_captured: backend=dxgi-duplication, coverage=frame-only, 1024×768 PNG 331,075 bytes; fallbackUsed=false; pipelineHooksUsed=false |
| Render capture fallback policy (unit) | L1 error -> L0 dwm-desktop-gdi pixels-only with fallbackUsed=true + fallbackReason + limitation; both-fail error surfaced |
| Frame-only evidence schema guard (unit) | serialized frame omits drawCalls/shaders/resources/swapchain; valid_shape rejects pipeline arrays in frame-only coverage |
| Render test apps | `render-test-app-d3d11.exe --frames 20` exit 0; `render-test-app-d2d.exe --frames 20` exit 0 |
| Frida automated loop | 10/10 fresh-snapshot acceptance runs confirmed; 798-825 API calls, 9 distinct APIs and 5 confirmed categories per run; final rebuilt executable direct run exit 0 |
| Installer/uninstaller | final 11.25 GB package: 3,592 files / 11,770,684,873 bytes; outside writes 0; uninstall removed directory |

The private Windows GUI test sample used during development is not included in this repository.

