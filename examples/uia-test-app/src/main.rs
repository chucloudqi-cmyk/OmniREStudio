#![cfg_attr(not(windows), allow(dead_code))]

#[cfg(windows)]
mod app {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::UpdateWindow;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, LoadCursorW, PostQuitMessage,
        RegisterClassExW, SetWindowTextW, ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW,
        IDC_ARROW, MSG, SW_SHOW, WINDOW_EX_STYLE, WM_CREATE, WM_DESTROY, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    };

    static STATUS_HWND: AtomicIsize = AtomicIsize::new(0);
    static EDIT_HWND: AtomicIsize = AtomicIsize::new(0);

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[allow(clippy::type_complexity)]
    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_CREATE => {
                let hinst = GetModuleHandleW(std::ptr::null());
                let controls: [(&str, &str, u32, i32, i32, i32, i32, isize); 5] = [
                    ("STATIC", "Name:", 0x5000_0000, 20, 20, 80, 24, 200),
                    ("EDIT", "hello-uia", 0x5000_0080, 110, 18, 240, 26, 201),
                    ("BUTTON", "Invoke Me", 0x5000_0000, 20, 60, 120, 32, 101),
                    ("BUTTON", "Enable Option", 0x5000_0003, 160, 60, 160, 32, 102),
                    ("STATIC", "status: ready", 0x5000_0000, 20, 110, 320, 24, 203),
                ];
                for (class, text, style, x, y, w, h, id) in controls {
                    let cw = wide(class);
                    let tw = wide(text);
                    let child = CreateWindowExW(
                        0 as WINDOW_EX_STYLE, cw.as_ptr(), tw.as_ptr(), style, x, y, w, h, hwnd,
                        id, hinst, std::ptr::null(),
                    );
                    if id == 203 { STATUS_HWND.store(child, Ordering::SeqCst); }
                    if id == 201 { EDIT_HWND.store(child, Ordering::SeqCst); }
                }
            }
            0x0111 => {
                let id = (wparam & 0xffff) as i32;
                let status = STATUS_HWND.load(Ordering::SeqCst);
                if status != 0 {
                    let msg = match id {
                        101 => "status: invoked",
                        102 => "status: toggled",
                        _ => "",
                    };
                    if !msg.is_empty() {
                        let mw = wide(msg);
                        SetWindowTextW(status, mw.as_ptr());
                    }
                }
            }
            WM_DESTROY => PostQuitMessage(0),
            _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
        }
        0
    }

    pub fn run() -> Result<(), String> {
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let class_name = wide("OmniUiaTestWindow");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: 0,
                hCursor: LoadCursorW(0, IDC_ARROW),
                hbrBackground: (0x0000_0005 + 1) as isize,
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: 0,
            };
            if RegisterClassExW(&wc) == 0 {
                return Err("RegisterClassExW failed".into());
            }
            let title = wide("OmniRE UIA Test App");
            let hwnd = CreateWindowExW(
                0 as WINDOW_EX_STYLE, class_name.as_ptr(), title.as_ptr(), WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                80, 80, 420, 220, 0, 0, hinst, std::ptr::null(),
            );
            if hwnd == 0 {
                return Err("CreateWindowExW failed".into());
            }
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) != 0 {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn main() {
    if let Err(e) = app::run() {
        eprintln!("uia-test-app: {}", e);
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    println!("uia-test-app is a Windows-only Win32 UI Automation regression sample");
}
