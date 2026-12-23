//! COM2 (16550 UART) fallback transport configuration for WS8 (v3.0 M1).
//!
//! QEMU's virtual 16550 does not enforce a physical baud rate, but Windows still requires a valid
//! `DCB`. Software/hardware flow control and DTR/RTS handshake toggling are disabled explicitly;
//! DTR/RTS are held enabled. Read/write timeouts are bounded so a half-frame or stalled peer cannot
//! pin a COM handle indefinitely.

pub const COM2_BAUD_RATE: u32 = 115_200;
pub const COM2_READ_TOTAL_TIMEOUT_CONSTANT_MS: u32 = 100;
pub const COM2_WRITE_TOTAL_TIMEOUT_CONSTANT_MS: u32 = 30_000;
pub const COM2_QUEUE_BYTES: u32 = 64 * 1024;
const _: () = assert!(COM2_QUEUE_BYTES >= 64 * 1024);

/// Win32 `DTR_CONTROL_ENABLE` (hold DTR high; do not use `DTR_CONTROL_HANDSHAKE`).
pub const DTR_CONTROL_ENABLE: u32 = 1;
/// Win32 `RTS_CONTROL_ENABLE` (hold RTS high; do not use `RTS_CONTROL_HANDSHAKE`).
pub const RTS_CONTROL_ENABLE: u32 = 1;

/// Build the Win32 DCB bitfield: `fBinary=1`, `fParity=0`, all software/hardware flow control off,
/// DTR/RTS held enabled (not handshake), `fTXContinueOnXoff=1`, `fAbortOnError=0`.
///
/// Bit layout follows `winbase.h` `DCB` bitfields (LSB first):
/// `fBinary:1, fParity:1, fOutxCtsFlow:1, fOutxDsrFlow:1, fDtrControl:2, fDsrSensitivity:1,
/// fTXContinueOnXoff:1, fOutX:1, fInX:1, fErrorChar:1, fNull:1, fRtsControl:2, fAbortOnError:1`.
pub const fn com2_dcb_bitfield() -> u32 {
    // All unset bits are zero: fParity (bit 1), fOutxCtsFlow (2), fOutxDsrFlow (3), fDsrSensitivity (6),
    // fOutX (8), fInX (9), fErrorChar (10), fNull (11), fAbortOnError (14), fDummy2 (15..31).
    (1u32 << 0) // fBinary
        | (DTR_CONTROL_ENABLE << 4) // fDtrControl: held enabled, not handshake
        | (1u32 << 7) // fTXContinueOnXoff (does not block TX)
        | (RTS_CONTROL_ENABLE << 12) // fRtsControl: held enabled, not handshake
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Com2Timeouts {
    pub read_interval_timeout: u32,
    pub read_total_timeout_multiplier: u32,
    pub read_total_timeout_constant: u32,
    pub write_total_timeout_multiplier: u32,
    pub write_total_timeout_constant: u32,
}

/// Bounded synchronous timeout profile. Preferred transport implementation uses overlapped I/O
/// plus a cancellation event; this profile is the explicit safe fallback when synchronous calls
/// are used (`ReadFile` returns as soon as bytes arrive or after the constant timeout so callers
/// can observe cancellation and half-frame timeouts).
pub const fn com2_timeouts() -> Com2Timeouts {
    Com2Timeouts {
        read_interval_timeout: u32::MAX, // MAXDWORD: return as soon as bytes arrive
        read_total_timeout_multiplier: 0,
        read_total_timeout_constant: COM2_READ_TOTAL_TIMEOUT_CONSTANT_MS,
        write_total_timeout_multiplier: 0,
        write_total_timeout_constant: COM2_WRITE_TOTAL_TIMEOUT_CONSTANT_MS,
    }
}

#[cfg(windows)]
pub mod win {
    use super::*;
    use windows_sys::Win32::Devices::Communication::{SetCommState, SetCommTimeouts, SetupComm, COMMTIMEOUTS, DCB, NOPARITY, ONESTOPBIT};
    use windows_sys::Win32::Foundation::{GetLastError, HANDLE};

    /// Apply the COM2 fallback profile to an open Windows serial handle. The caller is responsible
    /// for opening `\\.\COM2` with `FILE_FLAG_OVERLAPPED` when using the preferred overlapped I/O
    /// reader and for closing the handle after cancelling pending I/O.
    ///
    /// # Safety
    /// `handle` must be a valid open Win32 communication handle for the duration of the call.
    pub unsafe fn apply_com2_config(handle: isize) -> Result<(), String> {
        apply_com2_config_with_baud(handle, COM2_BAUD_RATE)
    }

    /// Same COM2 profile with a caller-selected DCB baud rate (QEMU 16550 is virtual; this lets
    /// diagnostics test whether the guest driver's baud pacing affects throughput).
    ///
    /// # Safety
    /// `handle` must be a valid open Win32 communication handle for the duration of the call.
    pub unsafe fn apply_com2_config_with_baud(handle: isize, baud_rate: u32) -> Result<(), String> {
        if baud_rate == 0 { return Err("COM2 baud rate must be > 0".to_string()); }
        let h = handle as HANDLE;
        if SetupComm(h, COM2_QUEUE_BYTES, COM2_QUEUE_BYTES) == 0 {
            return Err(format!("SetupComm(COM2) failed: win32 error {}", GetLastError()));
        }
        let dcb = DCB {
            DCBlength: std::mem::size_of::<DCB>() as u32,
            BaudRate: baud_rate,
            _bitfield: com2_dcb_bitfield(),
            wReserved: 0,
            XonLim: 0,
            XoffLim: 0,
            ByteSize: 8,
            Parity: NOPARITY,
            StopBits: ONESTOPBIT,
            XonChar: 0,
            XoffChar: 0,
            ErrorChar: 0,
            EofChar: 0,
            EvtChar: 0,
            wReserved1: 0,
        };
        if SetCommState(h, &dcb) == 0 {
            return Err(format!("SetCommState(COM2) failed: win32 error {}", GetLastError()));
        }
        let t = com2_timeouts();
        let timeouts = COMMTIMEOUTS {
            ReadIntervalTimeout: t.read_interval_timeout,
            ReadTotalTimeoutMultiplier: t.read_total_timeout_multiplier,
            ReadTotalTimeoutConstant: t.read_total_timeout_constant,
            WriteTotalTimeoutMultiplier: t.write_total_timeout_multiplier,
            WriteTotalTimeoutConstant: t.write_total_timeout_constant,
        };
        if SetCommTimeouts(h, &timeouts) == 0 {
            return Err(format!("SetCommTimeouts(COM2) failed: win32 error {}", GetLastError()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com2_dcb_disables_flow_control_and_holds_dtr_rts() {
        let bits = com2_dcb_bitfield();
        assert_eq!(bits & 1, 1, "fBinary must be enabled");
        assert_eq!((bits >> 1) & 1, 0, "fParity must be off");
        assert_eq!((bits >> 2) & 1, 0, "fOutxCtsFlow must be off");
        assert_eq!((bits >> 3) & 1, 0, "fOutxDsrFlow must be off");
        assert_eq!((bits >> 4) & 0b11, DTR_CONTROL_ENABLE, "DTR must be held enabled, not handshake");
        assert_eq!((bits >> 6) & 1, 0, "fDsrSensitivity must be off");
        assert_eq!((bits >> 8) & 1, 0, "fOutX must be off");
        assert_eq!((bits >> 9) & 1, 0, "fInX must be off");
        assert_eq!((bits >> 12) & 0b11, RTS_CONTROL_ENABLE, "RTS must be held enabled, not handshake");
        assert_eq!((bits >> 14) & 1, 0, "fAbortOnError must be off");
    }

    #[test]
    fn com2_timeouts_are_bounded() {
        let t = com2_timeouts();
        assert_eq!(t.read_interval_timeout, u32::MAX);
        assert_eq!(t.read_total_timeout_multiplier, 0);
        assert_eq!(t.read_total_timeout_constant, COM2_READ_TOTAL_TIMEOUT_CONSTANT_MS);
        assert!(t.read_total_timeout_constant > 0 && t.read_total_timeout_constant <= 1_000);
        assert_eq!(t.write_total_timeout_multiplier, 0);
        assert_eq!(t.write_total_timeout_constant, COM2_WRITE_TOTAL_TIMEOUT_CONSTANT_MS);
    }
}

#[cfg(windows)]
pub mod win_stream {
    //! Synchronous bounded COM2 stream built on the serial_com2 DCB/COMMTIMEOUTS profile.
    //! Read timeout is surfaced as `TimedOut`/`WouldBlock` (never as EOF) so the runtime server
    //! keeps its session alive while waiting for bytes. Overlapped I/O + CancelIoEx is the next
    //! hardening step for cancellation under a stalled guest driver.

    use std::io::{self, Read, Write};
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING};

    pub struct ComPortStream {
        handle: HANDLE,
    }

    impl ComPortStream {
        pub fn open(path: &str) -> io::Result<Self> {
            Self::open_with_baud(path, super::COM2_BAUD_RATE)
        }

        pub fn open_with_baud(path: &str, baud_rate: u32) -> io::Result<Self> {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    0,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: handle was just opened successfully and remains owned by this function until
            // wrapped in ComPortStream (or closed on the error path below).
            if let Err(e) = unsafe { super::win::apply_com2_config_with_baud(handle as isize, baud_rate) } {
                unsafe { CloseHandle(handle); }
                return Err(io::Error::other(e));
            }
            Ok(Self { handle })
        }

        /// Open a device path without applying the COM2 DCB profile (used for virtio-serial
        /// Windows devices such as `\\.\Global\omni-runtime`).
        pub fn open_raw(path: &str) -> io::Result<Self> {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    0,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle })
        }
    }

    impl Read for ComPortStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut read: u32 = 0;
            let requested = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), requested, &mut read, std::ptr::null_mut()) };
            if ok == 0 {
                let e = io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(121) | Some(1460)) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, format!("COM2 read timeout: {}", e)));
                }
                return Err(e);
            }
            if read == 0 {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "COM2 read returned no bytes"));
            }
            Ok(read as usize)
        }
    }

    impl Write for ComPortStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut written: u32 = 0;
            let requested = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { WriteFile(self.handle, buf.as_ptr(), requested, &mut written, std::ptr::null_mut()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for ComPortStream {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.handle); }
        }
    }
    #[test]
    fn missing_com_port_open_fails() {
        let result = ComPortStream::open("\\\\.\\OMNI_NONEXISTENT_COM");
        assert!(result.is_err(), "opening a nonexistent COM device must fail");
    }

}
