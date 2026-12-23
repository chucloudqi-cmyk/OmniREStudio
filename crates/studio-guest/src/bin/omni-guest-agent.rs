#[cfg(not(target_os = "windows"))]
use std::io::{BufReader, Write};

#[cfg(target_os = "windows")]
mod com {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{self, Read};
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Devices::Communication::{COMMTIMEOUTS, DCB, GetCommState, NOPARITY, ONESTOPBIT, SetCommState, SetCommTimeouts};
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, ReadFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING};

    pub struct ComReader { pub handle: isize }
    impl Read for ComReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() { return Ok(0); }
            let mut n: u32 = 0;
            let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), 1, &mut n, std::ptr::null_mut()) };
            if ok == 0 { return Err(io::Error::last_os_error()); }
            Ok(n as usize)
        }
    }

    pub fn open(path: &str) -> io::Result<(File, ComReader)> {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe { CreateFileW(wide.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0) };
        if h == INVALID_HANDLE_VALUE { return Err(io::Error::last_os_error()); }
        unsafe {
            let mut dcb: DCB = std::mem::zeroed();
            dcb.DCBlength = std::mem::size_of::<DCB>() as u32;
            if GetCommState(h, &mut dcb) == 0 { let e = io::Error::last_os_error(); CloseHandle(h); return Err(e); }
            dcb.BaudRate = 115200; dcb.ByteSize = 8; dcb.Parity = NOPARITY; dcb.StopBits = ONESTOPBIT;
            // fBinary=1, fDtrControl=ENABLE, fRtsControl=ENABLE
            dcb._bitfield = 1 | (1 << 4) | (1 << 12);
            if SetCommState(h, &dcb) == 0 { let e = io::Error::last_os_error(); CloseHandle(h); return Err(e); }
            let to = COMMTIMEOUTS { ReadIntervalTimeout: 0, ReadTotalTimeoutMultiplier: 0, ReadTotalTimeoutConstant: 0, WriteTotalTimeoutMultiplier: 0, WriteTotalTimeoutConstant: 0 };
            if SetCommTimeouts(h, &to) == 0 { let e = io::Error::last_os_error(); CloseHandle(h); return Err(e); }
            let file = File::from_raw_handle(h as *mut c_void);
            Ok((file, ComReader { handle: h }))
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let stdio_mode = args.iter().any(|a| a == "--stdio");
    let runtime_server = args.iter().any(|a| a == "--runtime-server");
    let runtime_virtio = args.iter().any(|a| a == "--virtio");
    let runtime_baud = args
        .iter()
        .position(|a| a == "--baud")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<u32>().ok())
        .or_else(|| std::env::var("OMNI_GUEST_RUNTIME_BAUD").ok().and_then(|v| v.parse::<u32>().ok()))
        .unwrap_or(studio_guest::serial_com2::COM2_BAUD_RATE);
    #[cfg(target_os = "windows")]
    {
        if runtime_server {
            let explicit_path = args
                .iter()
                .position(|a| a == "--runtime-com")
                .and_then(|i| args.get(i + 1))
                .cloned()
                .or_else(|| std::env::var("OMNI_GUEST_RUNTIME_COM").ok());
            let path = explicit_path.clone().unwrap_or_else(|| {
                if runtime_virtio { "\\\\.\\Global\\omni-runtime".to_string() } else { "\\\\.\\COM2".to_string() }
            });
            let open_result = if runtime_virtio {
                // virtio-serial Windows port: \\.\Global\<port name> (no DCB baud profile).
                studio_guest::serial_com2::win_stream::ComPortStream::open_raw(&path)
            } else {
                studio_guest::serial_com2::win_stream::ComPortStream::open_with_baud(&path, runtime_baud)
            };
            match open_result {
                Ok(stream) => match studio_guest::runtime_server::serve_runtime_connection(stream) {
                    Ok(()) => return,
                    Err(e) => {
                        eprintln!("omni-guest-agent: runtime server on {} stopped: {}", path, e);
                        std::process::exit(2);
                    }
                },
                Err(e) => {
                    eprintln!("omni-guest-agent: cannot open runtime device {}: {}", path, e);
                    std::process::exit(2);
                }
            }
        }
        if !stdio_mode {
            let path = std::env::var("OMNI_GUEST_COM").unwrap_or_else(|_| "\\\\.\\COM1".to_string());
            match com::open(&path) {
                Ok((file, reader)) => {
                    let reader = std::io::BufReader::new(reader);
                    let _ = studio_guest::run_agent(reader, file);
                    return;
                }
                Err(e) => eprintln!("omni-guest-agent: cannot open/configure {}: {}; falling back to stdio", path, e),
            }
        }
    }
    let _ = stdio_mode;
    #[cfg(not(target_os = "windows"))]
    let _ = (runtime_server, runtime_virtio, runtime_baud);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let _ = studio_guest::run_agent(stdin.lock(), stdout.lock());
}
