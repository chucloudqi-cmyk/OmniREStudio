# Windows Guest and Capability Adapters

## Guest image
- Windows 10 Pro 22H2, built locally by the user, used for local testing only and never redistributed.
- WHPX runs with one vCPU and the default CPU model; `-snapshot` keeps the base image clean.
- Conservative cleanup disables non-essential services and clears caches without removing Appx, Edge, WebView2 or store runtimes.

## Guest agent operations
- `ping`, `sysinfo`, `proc_list`, `module_list`, `window_list`, `screen_capture`.
- `screen_capture` uses Win32 GDI BitBlt. The sample loop prefers the DWM-composited desktop DC because DirectX window DCs may return black frames.

## Adapter scope
- **render-capture**: DWM desktop GDI screenshots only. No D3D11/D2D pipeline capture.
- **gui-uia**: Win32 `EnumWindows` window list only. Not a full UI Automation tree.
- **frida**: manual diagnostic verified API argument capture; automated loop remains partial.

