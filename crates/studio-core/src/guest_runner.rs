use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use studio_guest::{GuestRequest, GuestResponse, MAX_FRAME_BYTES, READY_EVENT};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestStep { pub id: String, pub name: String, pub status: String, pub detail: String, pub duration_ms: u64 }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestSelfTestReport {
    pub overall: String,
    pub backend: String,
    pub accelerator: String,
    pub guest_os: String,
    pub guest_arch: String,
    pub kernel: String,
    pub protocol: u32,
    pub snapshot_rollback_verified: bool,
    pub snapshots: String,
    pub steps: Vec<GuestStep>,
    pub boot_log_tail: Vec<String>,
    pub qemu_log: String,
    pub finished_at: String,
}

fn now_iso() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("unix:{}", secs)
}

pub const MIN_VM_VCPU: u32 = 1;
pub const MAX_VM_VCPU: u32 = 64;
pub const MIN_VM_MEMORY_MB: u64 = 256;
pub const MAX_VM_MEMORY_MB: u64 = 65_536;
pub const MIN_VM_RUNTIME_MS: u64 = 1_000;
pub const MAX_VM_RUNTIME_SEC: u64 = 86_400;
pub const MIN_VM_DISK_GB: u32 = 1;
pub const MAX_VM_DISK_GB: u32 = 4_096;
pub const DEFAULT_VM_DISK_GB: u32 = 64;

/// Effective VM resource budget handed to QEMU. Broker callers compute this as the strict
/// minimum of action constraints and the sandbox profile; no silent raising is performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestVmLimits {
    pub vcpu: u32,
    pub memory_mb: u64,
    pub runtime: Duration,
    pub disk_gb: u32,
}

impl GuestVmLimits {
    pub fn validate(&self) -> Result<(), String> {
        if self.vcpu < MIN_VM_VCPU || self.vcpu > MAX_VM_VCPU {
            return Err(format!("INVALID_VM_LIMIT: vcpu {} outside {}..={}", self.vcpu, MIN_VM_VCPU, MAX_VM_VCPU));
        }
        if self.memory_mb < MIN_VM_MEMORY_MB || self.memory_mb > MAX_VM_MEMORY_MB {
            return Err(format!("INVALID_VM_LIMIT: memory_mb {} outside {}..={}", self.memory_mb, MIN_VM_MEMORY_MB, MAX_VM_MEMORY_MB));
        }
        let runtime_ms = self.runtime.as_millis();
        if runtime_ms < MIN_VM_RUNTIME_MS as u128 || self.runtime.as_secs() > MAX_VM_RUNTIME_SEC {
            return Err(format!("INVALID_VM_LIMIT: runtime {:?} outside {}ms..={}s", self.runtime, MIN_VM_RUNTIME_MS, MAX_VM_RUNTIME_SEC));
        }
        if self.disk_gb < MIN_VM_DISK_GB || self.disk_gb > MAX_VM_DISK_GB {
            return Err(format!("INVALID_VM_LIMIT: disk_gb {} outside {}..={}", self.disk_gb, MIN_VM_DISK_GB, MAX_VM_DISK_GB));
        }
        Ok(())
    }
}

fn default_vcpu(accel: &str) -> u32 { if accel == "whpx" { 1 } else { 2 } }

fn qemu_resource_args(vcpu: u32, memory_mb: u64) -> Vec<String> {
    vec!["-m".into(), memory_mb.to_string(), "-smp".into(), vcpu.to_string()]
}

/// WS8 runtime channel transport preference. Both modes use a loopback-only QEMU chardev that
/// connects (and reconnects) to a host-owned listener; no SLIRP/hostfwd network device is involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeChannelMode {
    /// Preferred primary path: virtio-serial port named `omni-runtime`.
    VirtioSerial,
    /// Compatibility fallback: second 16550 UART (`COM2` in the Windows guest).
    Com2,
}

/// Build QEMU arguments for the WS8 runtime channel. The host connects to the chardev TCP port
/// with `RuntimeClient`; guest-side COM2 opens `\\.\COM2` with the bounded `serial_com2` profile.
pub fn qemu_runtime_channel_args(mode: RuntimeChannelMode, chardev_port: u16) -> Vec<String> {
    let chardev = format!("socket,id=omni_rt,host=127.0.0.1,port={},reconnect-ms=500", chardev_port);
    let mut args = vec!["-chardev".to_string(), chardev];
    match mode {
        RuntimeChannelMode::VirtioSerial => {
            args.extend(["-device".to_string(), "virtio-serial-pci".to_string()]);
            args.extend(["-device".to_string(), "virtserialport,chardev=omni_rt,name=omni-runtime".to_string()]);
        }
        RuntimeChannelMode::Com2 => {
            args.extend(["-serial".to_string(), "chardev:omni_rt".to_string()]);
        }
    }
    args
}

fn enforce_disk_limit(path: &Path, limit_bytes: u64, label: &str) -> Result<(), String> {
    if let Ok(md) = fs::metadata(path) {
        if md.len() > limit_bytes {
            return Err(format!("DISK_LIMIT_EXCEEDED: {} {} is {} bytes > max_disk_gb budget {} bytes", label, path.display(), md.len(), limit_bytes));
        }
    }
    Ok(())
}


#[cfg(windows)]
pub(crate) mod win_job {
    //! Minimal Win32 Job Object wrapper (KILL_ON_JOB_CLOSE) so QEMU is reaped by the kernel even
    //! if the host process crashes, is Ctrl+C'd, or unwinds without running ChildGuard::drop.

    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(h_job: Handle, job_object_information_class: i32, lp_job_object_information: *const c_void, cb_job_object_information: u32) -> i32;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    pub(crate) struct WinJobObject {
        handle: Handle,
    }

    impl WinJobObject {
        pub(crate) fn create_kill_on_close() -> Result<Self, String> {
            let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if handle.is_null() {
                return Err(format!("CreateJobObjectW failed: win32 error {}", unsafe { GetLastError() }));
            }
            let job = Self { handle };
            let info = JobObjectExtendedLimitInformation {
                basic_limit_information: JobObjectBasicLimitInformation {
                    per_process_user_time_limit: 0,
                    per_job_user_time_limit: 0,
                    limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    minimum_working_set_size: 0,
                    maximum_working_set_size: 0,
                    active_process_limit: 0,
                    affinity: 0,
                    priority_class: 0,
                    scheduling_class: 0,
                },
                io_info: IoCounters {
                    read_operation_count: 0,
                    write_operation_count: 0,
                    other_operation_count: 0,
                    read_transfer_count: 0,
                    write_transfer_count: 0,
                    other_transfer_count: 0,
                },
                process_memory_limit: 0,
                job_memory_limit: 0,
                peak_process_memory_used: 0,
                peak_job_memory_used: 0,
            };
            let ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &info as *const JobObjectExtendedLimitInformation as *const c_void,
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: win32 error {}", err));
            }
            Ok(job)
        }

        pub(crate) fn assign(&self, child: &Child) -> Result<(), String> {
            let process = child.as_raw_handle() as Handle;
            let ok = unsafe { AssignProcessToJobObject(self.handle, process) };
            if ok == 0 {
                return Err(format!("AssignProcessToJobObject failed: win32 error {}", unsafe { GetLastError() }));
            }
            Ok(())
        }

        pub(crate) fn close(&mut self) {
            if !self.handle.is_null() {
                unsafe { CloseHandle(self.handle); }
                self.handle = std::ptr::null_mut();
            }
        }
    }

    impl Drop for WinJobObject {
        fn drop(&mut self) {
            self.close();
        }
    }
}


/// Owns a spawned QEMU child process and guarantees kill + wait on every early return or panic unwind.
/// On Windows the child is additionally assigned to a Job Object with KILL_ON_JOB_CLOSE so a host
/// crash/Ctrl+C still causes the kernel to terminate QEMU (and any descendants).
struct ChildGuard {
    child: Option<Child>,
    /// Held open for the guard lifetime; closing the handle (including on host crash) triggers
    /// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE for QEMU and its descendants.
    #[cfg(windows)]
    _job: Option<win_job::WinJobObject>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        #[cfg(windows)]
        let job = match win_job::WinJobObject::create_kill_on_close() {
            Ok(job) => match job.assign(&child) {
                Ok(()) => Some(job),
                Err(e) => { eprintln!("[hardening] QEMU Job Object assignment unavailable: {}", e); None }
            },
            Err(e) => { eprintln!("[hardening] QEMU Job Object unavailable: {}", e); None }
        };
        Self { child: Some(child), #[cfg(windows)] _job: job }
    }
    fn is_active(&self) -> bool { self.child.is_some() }
    #[cfg(all(test, windows))]
    fn job_assigned(&self) -> bool { self._job.is_some() }
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let Some(child) = self.child.as_mut() else { return Ok(None); };
        match child.try_wait() {
            Ok(Some(status)) => { self.child = None; Ok(Some(status)) }
            other => other,
        }
    }
    /// Idempotent terminate + reap. Safe to call from both explicit `GuestSession::shutdown` and Drop.
    fn terminate_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) { self.terminate_and_wait(); }
}

fn append_guest_frame_bytes(acc: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) -> Result<(), String> {
    if acc.len().saturating_add(chunk.len()) > max_bytes {
        acc.clear();
        return Err(format!("guest frame exceeds MAX_FRAME_BYTES ({} bytes); oversized frame rejected and buffer cleared", max_bytes));
    }
    acc.extend_from_slice(chunk);
    Ok(())
}

fn qemu_sidecar(qemu: &Path, name: &str) -> Option<PathBuf> {
    let p = qemu.parent()?.join(name);
    if p.is_file() { Some(p) } else { None }
}

pub fn find_qemu_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("OMNI_QEMU_PATH") { let pb = PathBuf::from(p); if pb.is_file() { return Some(pb); } }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            candidates.push(d.join("runtime/qemu/qemu-system-x86_64.exe"));
            candidates.push(d.join("../runtime/qemu/qemu-system-x86_64.exe"));
            candidates.push(d.join("../../dist/OmniREStudio/runtime/qemu/qemu-system-x86_64.exe"));
            candidates.push(d.join("../../../dist/OmniREStudio/runtime/qemu/qemu-system-x86_64.exe"));
            candidates.push(d.join("../../dist/OmniREStudio_final/runtime/qemu/qemu-system-x86_64.exe"));
            candidates.push(d.join("../../../dist/OmniREStudio_final/runtime/qemu/qemu-system-x86_64.exe"));
        }
    }
    candidates.push(PathBuf::from("dist/OmniREStudio/runtime/qemu/qemu-system-x86_64.exe"));
    candidates.push(PathBuf::from("dist/OmniREStudio_final/runtime/qemu/qemu-system-x86_64.exe"));
    candidates.push(PathBuf::from("runtime/qemu/qemu-system-x86_64.exe"));
    candidates.push(PathBuf::from("../dist/OmniREStudio/runtime/qemu/qemu-system-x86_64.exe"));
    candidates.push(PathBuf::from("../dist/OmniREStudio_final/runtime/qemu/qemu-system-x86_64.exe"));
    candidates.into_iter().find(|c| c.is_file())
}

pub fn find_linux_guest_assets() -> Result<(PathBuf, PathBuf), String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(d) = std::env::var("OMNI_LINUX_GUEST_DIR") { dirs.push(PathBuf::from(d)); }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.join("runtime/guest/linux"));
            dirs.push(d.join("../runtime/guest/linux"));
            dirs.push(d.join("../../dist/OmniREStudio/runtime/guest/linux"));
            dirs.push(d.join("../../../dist/OmniREStudio/runtime/guest/linux"));
        }
    }
    dirs.push(PathBuf::from("dist/OmniREStudio/runtime/guest/linux"));
    dirs.push(PathBuf::from("runtime/guest/linux"));
    dirs.push(PathBuf::from("../dist/OmniREStudio/runtime/guest/linux"));
    if let Some(q) = find_qemu_binary() { if let Some(qdir) = q.parent() { dirs.push(qdir.join("../guest/linux")); } }
    for d in dirs {
        let kernel = d.join("vmlinuz-virt");
        if !kernel.is_file() { continue; }
        let initrd = d.join("initramfs.cpio");
        if initrd.is_file() { return Ok((kernel, initrd)); }
        let agent = d.join("omni-guest-agent-linux-x86_64");
        if agent.is_file() {
            let bytes = fs::read(&agent).map_err(|e| format!("read guest agent: {}", e))?;
            let img = build_initramfs(&bytes);
            fs::write(&initrd, &img).map_err(|e| format!("write initramfs: {}", e))?;
            return Ok((kernel, initrd));
        }
    }
    Err("Linux guest assets not found: need runtime/guest/linux/vmlinuz-virt plus initramfs.cpio or omni-guest-agent-linux-x86_64".into())
}

fn newc_entry(ino: u32, name: &str, mode: u32, data: &[u8], rdev_major: u32, rdev_minor: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let name_bytes = name.as_bytes();
    let namesize = name_bytes.len() + 1;
    let hdr = format!("070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        ino, mode, 0u32, 0u32, if (mode & 0o170000) == 0o040000 { 2u32 } else { 1u32 }, 0u32, data.len(), 0u32, 0u32, rdev_major, rdev_minor, namesize, 0u32);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);
    while out.len() % 4 != 0 { out.push(0); }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 { out.push(0); }
    out
}

/// Build an uncompressed initramfs (newc cpio) whose /init is the static guest agent ELF.
pub fn build_initramfs(agent_elf: &[u8]) -> Vec<u8> {
    let mut img = Vec::new();
    let mut ino = 1u32;
    for (name, mode) in [("dev", 0o040755u32), ("proc", 0o040755), ("sys", 0o040755), ("tmp", 0o041777)] {
        img.extend_from_slice(&newc_entry(ino, name, mode, &[], 0, 0)); ino += 1;
    }
    img.extend_from_slice(&newc_entry(ino, "dev/console", 0o020600, &[], 5, 1)); ino += 1;
    img.extend_from_slice(&newc_entry(ino, "dev/ttyS0", 0o020600, &[], 4, 64)); ino += 1;
    img.extend_from_slice(&newc_entry(ino, "init", 0o100755, agent_elf, 0, 0)); ino += 1;
    img.extend_from_slice(&newc_entry(ino, "TRAILER!!!", 0, &[], 0, 0));
    while img.len() % 512 != 0 { img.push(0); }
    img
}

fn free_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback port: {}", e))?;
    let p = l.local_addr().map_err(|e| e.to_string())?.port();
    drop(l);
    Ok(p)
}

fn connect_loopback(port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr = format!("127.0.0.1:{}", port);
    let start = Instant::now();
    loop {
        match TcpStream::connect(&addr) {
            Ok(s) => return Ok(s),
            Err(e) => {
                if start.elapsed() >= timeout { return Err(format!("connect {} failed: {}", addr, e)); }
                std::thread::sleep(Duration::from_millis(90));
            }
        }
    }
}

struct QmpClient { reader: BufReader<TcpStream>, writer: TcpStream, next_id: u64 }

impl QmpClient {
    fn connect(port: u16, timeout: Duration) -> Result<Self, String> {
        let s = connect_loopback(port, timeout)?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let writer = s.try_clone().map_err(|e| e.to_string())?;
        let mut c = QmpClient { reader: BufReader::new(s), writer, next_id: 1 };
        let mut greeting = String::new();
        c.reader.read_line(&mut greeting).map_err(|e| format!("QMP greeting: {}", e))?;
        let _ = c.cmd("qmp_capabilities", serde_json::Value::Null)?;
        Ok(c)
    }
    fn cmd(&mut self, execute: &str, arguments: serde_json::Value) -> Result<serde_json::Value, String> {
        let id = format!("q{}", self.next_id); self.next_id += 1;
        let mut obj = serde_json::json!({"execute": execute, "id": id});
        if !arguments.is_null() { obj["arguments"] = arguments; }
        let line = serde_json::to_string(&obj).map_err(|e| e.to_string())?;
        self.writer.write_all(line.as_bytes()).and_then(|_| self.writer.write_all(b"\n")).and_then(|_| self.writer.flush()).map_err(|e| format!("QMP write: {}", e))?;
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if Instant::now() > deadline { return Err(format!("QMP timeout waiting for {}", execute)); }
            let mut resp = String::new();
            let n = self.reader.read_line(&mut resp).map_err(|e| format!("QMP read: {}", e))?;
            if n == 0 { return Err("QMP connection closed".into()); }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(resp.trim()) else { continue; };
            if v.get("id").and_then(|x| x.as_str()) != Some(id.as_str()) { continue; }
            if let Some(err) = v.get("error") { return Err(format!("QMP {} error: {}", execute, err)); }
            return Ok(v.get("return").cloned().unwrap_or(serde_json::Value::Null));
        }
    }
    fn send_qcodes(&mut self, keys: &[&str], hold_ms: u64) -> Result<(), String> {
        let arr: Vec<serde_json::Value> = keys.iter().map(|k| serde_json::json!({"type": "qcode", "data": k})).collect();
        self.cmd("send-key", serde_json::json!({"keys": arr, "hold-time": hold_ms}))?;
        Ok(())
    }
    fn hmp(&mut self, command: &str) -> Result<String, String> {
        let ret = self.cmd("human-monitor-command", serde_json::json!({"command-line": command}))?;
        let text = ret.as_str().map(|s| s.to_string()).unwrap_or_else(|| ret.to_string());
        let lower = text.to_lowercase();
        if lower.contains("error") || lower.contains("unknown command") || lower.contains("not found") {
            return Err(format!("HMP '{}' failed: {}", command, text.trim()));
        }
        Ok(text)
    }
}

pub struct GuestSession {
    child: ChildGuard,
    qmp: QmpClient,
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    next_id: u64,
    pub serial_port: u16,
    pub qmp_port: u16,
    /// Host loopback port of the WS8 runtime chardev listener when started with a runtime channel.
    pub runtime_port: Option<u16>,
    runtime_listener: Option<TcpListener>,
    pub boot_log: Vec<String>,
    pub qemu_log: PathBuf,
    runtime_deadline: Option<Instant>,
}

impl GuestSession {
    pub fn start_linux(kernel: &Path, initrd: &Path, snapshot_disk: &Path, qemu_log: &Path, accel: &str, memory_mb: u64) -> Result<Self, String> {
        let qemu = find_qemu_binary().ok_or_else(|| "qemu-system-x86_64 not found".to_string())?;
        if let Some(parent) = qemu_log.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        let serial_port = free_port()?;
        let qmp_port = free_port()?;
        let mut cmd = Command::new(&qemu);
        cmd.arg("-accel").arg(accel)
            .arg("-m").arg(format!("{}", memory_mb)).arg("-smp").arg("1")
            .arg("-display").arg("none").arg("-nodefaults").arg("-no-reboot").arg("-nic").arg("none")
            .arg("-kernel").arg(kernel).arg("-initrd").arg(initrd)
            .arg("-append").arg("console=ttyS0 rdinit=/init loglevel=3 panic=-1")
            .arg("-serial").arg(format!("tcp:127.0.0.1:{},server=on,wait=off", serial_port))
            .arg("-qmp").arg(format!("tcp:127.0.0.1:{},server=on,wait=off", qmp_port))
            .arg("-drive").arg(format!("if=none,id=snapdata,file={},format=qcow2", snapshot_disk.to_string_lossy().replace('\\', "/")))
            .arg("-device").arg("virtio-blk-pci,drive=snapdata");
        let logf = File::create(qemu_log).map_err(|e| format!("create qemu log: {}", e))?;
        let logf2 = logf.try_clone().map_err(|e| e.to_string())?;
        cmd.stdin(Stdio::null()).stdout(Stdio::from(logf)).stderr(Stdio::from(logf2));
        #[cfg(windows)]
        { use std::os::windows::process::CommandExt; cmd.creation_flags(0x0800_0000); }
        let child = ChildGuard::new(cmd.spawn().map_err(|e| format!("spawn qemu: {}", e))?);
        let qmp = QmpClient::connect(qmp_port, Duration::from_secs(10))?;
        let stream = connect_loopback(serial_port, Duration::from_secs(10))?;
        stream.set_read_timeout(Some(Duration::from_millis(250))).ok();
        let writer = stream.try_clone().map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut boot_log: Vec<String> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if Instant::now() > deadline {
                let _ = qmp; // client dropped
                return Err(format!("guest agent did not become ready; boot log tail: {}", boot_log.iter().rev().take(8).cloned().collect::<Vec<_>>().join(" | ")));
            }
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => return Err("serial stream closed before ready".into()),
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).trim().to_string();
                    if line.is_empty() { continue; }
                    if line.contains(READY_EVENT) { boot_log.push(format!("[agent-ready] {}", line)); break; }
                    if boot_log.len() < 200 { boot_log.push(line); }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => { continue; }
                Err(e) => return Err(format!("serial read before ready: {}", e)),
            }
        }
        Ok(GuestSession { child, qmp, reader, writer, next_id: 1, serial_port, qmp_port, runtime_port: None, runtime_listener: None, boot_log, qemu_log: qemu_log.to_path_buf(), runtime_deadline: None })
    }
    /// Accept the QEMU runtime chardev connection (initial or after QEMU reconnects following a
    /// host-side disconnect). The listener is loopback-only and non-blocking internally.
    pub fn accept_runtime_connection(&self, timeout: Duration) -> Result<TcpStream, String> {
        let listener = self.runtime_listener.as_ref().ok_or_else(|| "runtime chardev listener was not configured for this session".to_string())?;
        let deadline = Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(format!("timed out after {} ms waiting for QEMU runtime chardev connection", timeout.as_millis()));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(format!("accept runtime chardev connection: {}", e)),
            }
        }
    }

    /// PID of the spawned QEMU process, when still owned by this session. Used by live fault
    /// injection to simulate an unexpected QEMU exit.
    pub fn qemu_pid(&self) -> Option<u32> {
        self.child.child.as_ref().map(|c| c.id())
    }

    pub fn request(&mut self, op: &str, args: serde_json::Value) -> Result<serde_json::Value, String> {
        let id = self.next_id; self.next_id += 1;
        let req = GuestRequest { id, op: op.to_string(), args };
        let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?; line.push('\n');
        self.writer.write_all(line.as_bytes()).and_then(|_| self.writer.flush()).map_err(|e| format!("guest write: {}", e))?;
        // Accumulate bytes across serial read timeouts: large responses (e.g. PNG screen capture base64)
        // arrive over many UART chunks, so a partial line must never be discarded on WouldBlock/TimedOut.
        let deadline = self.runtime_deadline
            .map(|d| d.min(Instant::now() + Duration::from_secs(90)))
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(90));
        let mut acc: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            if let Some(pos) = acc.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = acc.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&line);
                let Ok(resp) = serde_json::from_str::<GuestResponse>(text.trim()) else { continue; };
                if resp.id != id { continue; }
                if resp.ok { return Ok(resp.data); }
                return Err(resp.error.unwrap_or_else(|| "guest returned error".into()));
            }
            if Instant::now() > deadline { return Err(format!("guest timeout for op '{}' ({} bytes buffered; runtime deadline enforced)", op, acc.len())); }
            match self.reader.read(&mut tmp) {
                Ok(0) => return Err("guest serial closed".into()),
                Ok(n) => {
                    append_guest_frame_bytes(&mut acc, &tmp[..n], MAX_FRAME_BYTES)
                        .map_err(|e| format!("guest reader op '{}': {}", op, e))?;
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => { continue; }
                Err(e) => return Err(format!("guest read: {}", e)),
            }
        }
    }
    pub fn ping(&mut self) -> Result<(), String> { let v = self.request("ping", serde_json::json!({}))?; if v.get("pong").and_then(|x| x.as_bool()) == Some(true) { Ok(()) } else { Err(format!("unexpected ping reply: {}", v)) } }
    pub fn save_snapshot(&mut self, tag: &str) -> Result<(), String> {
        if !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { return Err("invalid snapshot tag".into()); }
        self.qmp.hmp(&format!("savevm {}", tag)).map(|_| ())
    }
    pub fn load_snapshot(&mut self, tag: &str) -> Result<(), String> {
        if !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { return Err("invalid snapshot tag".into()); }
        let r = self.qmp.hmp(&format!("loadvm {}", tag));
        std::thread::sleep(Duration::from_millis(350));
        r.map(|_| ())
    }
    pub fn list_snapshots(&mut self) -> Result<String, String> { self.qmp.hmp("info snapshots") }
    pub fn set_runtime_deadline(&mut self, deadline: Option<Instant>) {
        self.runtime_deadline = deadline;
    }
    pub fn shutdown(mut self) {
        if self.child.is_active() {
            let _ = self.qmp.cmd("quit", serde_json::Value::Null);
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                match self.child.try_wait() { Ok(Some(_)) => break, Ok(None) => {}, Err(_) => break }
                if Instant::now() > deadline { break; }
                std::thread::sleep(Duration::from_millis(80));
            }
            self.child.terminate_and_wait();
        }
        // Drop runs afterwards; ChildGuard::terminate_and_wait is idempotent (child already None).
    }
}

impl Drop for GuestSession {
    fn drop(&mut self) {
        self.child.terminate_and_wait();
    }
}

fn step(id: &str, name: &str, status: &str, detail: impl Into<String>, started: Instant) -> GuestStep {
    GuestStep { id: id.into(), name: name.into(), status: status.into(), detail: detail.into(), duration_ms: started.elapsed().as_millis() as u64 }
}

pub fn run_linux_guest_selftest(data_dir: &Path, accel: &str) -> Result<GuestSelfTestReport, String> {
    let (kernel, initrd) = find_linux_guest_assets()?;
    let qemu = find_qemu_binary().ok_or_else(|| "qemu-system-x86_64 not found".to_string())?;
    let work = data_dir.join("guest-selftest");
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let snap_disk = work.join("snapdata.qcow2");
    let qemu_img = qemu_sidecar(&qemu, "qemu-img.exe").or_else(|| qemu_sidecar(&qemu, "qemu-img"))
        .ok_or_else(|| "qemu-img not found next to qemu-system-x86_64".to_string())?;
    let st = Command::new(&qemu_img).args(["create", "-f", "qcow2"]).arg(&snap_disk).arg("64M").stdout(Stdio::null()).stderr(Stdio::null()).status().map_err(|e| format!("qemu-img spawn: {}", e))?;
    if !st.success() { return Err(format!("qemu-img create failed: {:?}", st.code())); }
    let qemu_log = work.join("qemu-guest.log");
    let mut steps: Vec<GuestStep> = Vec::new();
    let mut session = GuestSession::start_linux(&kernel, &initrd, &snap_disk, &qemu_log, accel, 256)?;
    let mut guest_os = String::new(); let mut guest_arch = String::new(); let mut kernel_rel = String::new(); let mut protocol = 0u32;
    let mut rollback_ok = false; let mut snapshots_text = String::new();
    // 1. ping + sysinfo
    let t = Instant::now();
    match session.ping() {
        Ok(_) => steps.push(step("guest.ping", "Guest Agent ping over QEMU serial", "passed", "guest-agent-ready + pong=true", t)),
        Err(e) => steps.push(step("guest.ping", "Guest Agent ping over QEMU serial", "failed", e, t)),
    }
    let t = Instant::now();
    match session.request("sysinfo", serde_json::json!({})) {
        Ok(v) => {
            guest_os = v.get("os").and_then(|x| x.as_str()).unwrap_or("").to_string();
            guest_arch = v.get("arch").and_then(|x| x.as_str()).unwrap_or("").to_string();
            kernel_rel = v.get("kernel").and_then(|x| x.as_str()).unwrap_or("?").to_string();
            protocol = v.get("protocol").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let ok = guest_os == "linux" && guest_arch == "x86_64";
            steps.push(step("guest.sysinfo", "Guest OS / arch / kernel", if ok { "passed" } else { "failed" }, format!("os={} arch={} kernel={} protocol={}", guest_os, guest_arch, kernel_rel, protocol), t));
        }
        Err(e) => steps.push(step("guest.sysinfo", "Guest OS / arch / kernel", "failed", e, t)),
    }
    // 2. kv before snapshot
    let t = Instant::now();
    let kv_ok = session.request("kv_set", serde_json::json!({"key":"marker", "value":"before-snapshot"})).is_ok()
        && session.request("kv_get", serde_json::json!({"key":"marker"})).ok().and_then(|v| v.get("value").and_then(|x| x.as_str()).map(|s| s == "before-snapshot")).unwrap_or(false);
    steps.push(step("guest.kv_roundtrip", "Guest Agent KV round-trip", if kv_ok { "passed" } else { "failed" }, "kv_set/kv_get marker=before-snapshot", t));
    // 3. savevm
    let t = Instant::now();
    let snap_name = "omni_snap_1";
    match session.save_snapshot(snap_name) {
        Ok(_) => steps.push(step("snapshot.save", "QMP savevm (qcow2 internal snapshot)", "passed", format!("savevm {}", snap_name), t)),
        Err(e) => steps.push(step("snapshot.save", "QMP savevm (qcow2 internal snapshot)", "failed", e, t)),
    }
    let t = Instant::now();
    match session.list_snapshots() {
        Ok(s) => { snapshots_text = s.trim().to_string(); let has = snapshots_text.contains(snap_name); steps.push(step("snapshot.list", "QMP info snapshots", if has { "passed" } else { "failed" }, format!("contains {}={}", snap_name, has), t)); }
        Err(e) => steps.push(step("snapshot.list", "QMP info snapshots", "failed", e, t)),
    }
    // 4. mutate after snapshot
    let t = Instant::now();
    let mutate_ok = session.request("kv_set", serde_json::json!({"key":"marker", "value":"after-snapshot"})).is_ok()
        && session.request("kv_get", serde_json::json!({"key":"marker"})).ok().and_then(|v| v.get("value").and_then(|x| x.as_str()).map(|s| s == "after-snapshot")).unwrap_or(false);
    steps.push(step("guest.mutate_after_snapshot", "Mutate guest state after snapshot", if mutate_ok { "passed" } else { "failed" }, "marker=after-snapshot", t));
    // 5. loadvm and verify rollback
    let t = Instant::now();
    match session.load_snapshot(snap_name) {
        Ok(_) => {
            let mut observed: Option<String> = None;
            let mut last_err = String::new();
            for _ in 0..8 {
                match session.request("kv_get", serde_json::json!({"key":"marker"})) {
                    Ok(v) => { observed = v.get("value").and_then(|x| x.as_str()).map(|s| s.to_string()); break; }
                    Err(e) => { last_err = e; std::thread::sleep(Duration::from_millis(250)); }
                }
            }
            rollback_ok = observed.as_deref() == Some("before-snapshot");
            let detail = if rollback_ok { format!("loadvm {} -> marker reverted to 'before-snapshot'", snap_name) } else { format!("loadvm {} -> marker={:?} (expected before-snapshot); last_err={}", snap_name, observed, last_err) };
            steps.push(step("snapshot.rollback", "Rollback guest memory via QMP loadvm", if rollback_ok { "passed" } else { "failed" }, detail, t));
        }
        Err(e) => steps.push(step("snapshot.rollback", "Rollback guest memory via QMP loadvm", "failed", e, t)),
    }
    let boot_tail = session.boot_log.iter().rev().take(12).cloned().collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>();
    session.shutdown();
    let any_failed = steps.iter().any(|s| s.status != "passed");
    let _fail_why = steps.iter().find(|x| x.status != "passed").map(|x| format!("{}: {}", x.id, x.detail)).unwrap_or_default();
    let report = GuestSelfTestReport {
        overall: if any_failed { "failed".into() } else { "passed".into() },
        backend: "qemu".into(), accelerator: accel.into(),
        guest_os, guest_arch, kernel: kernel_rel, protocol, snapshot_rollback_verified: rollback_ok,
        snapshots: snapshots_text, steps, boot_log_tail: boot_tail, qemu_log: qemu_log.to_string_lossy().to_string(), finished_at: now_iso(),
    };
    let _ = fs::write(work.join("guest-selftest-report.json"), serde_json::to_string_pretty(&report).unwrap_or_default());
    if any_failed { Err(format!("guest selftest failed; see {}", work.join("guest-selftest-report.json").display())) } else { Ok(report) }
}
impl GuestSession {
    /// Boot a full guest disk image (e.g. Windows 10 qcow2) with the serial guest agent.
    /// Network is disabled (-nic none). Uses WHPX when available, otherwise the caller may pass "tcg".
    #[allow(clippy::too_many_arguments)]
    fn start_image_inner(image: &Path, snapshot_disk: Option<&Path>, extra_disk: Option<&Path>, frida_hostfwd: Option<u16>, runtime_channel: Option<RuntimeChannelMode>, qemu_log: &Path, accel: &str, vcpu: u32, memory_mb: u64, boot_timeout: Duration, disk_gb: u32) -> Result<Self, String> {
        let qemu = find_qemu_binary().ok_or_else(|| "qemu-system-x86_64 not found".to_string())?;
        GuestVmLimits { vcpu, memory_mb, runtime: boot_timeout, disk_gb }.validate()?;
        let disk_limit_bytes = u64::from(disk_gb).saturating_mul(1024 * 1024 * 1024);
        enforce_disk_limit(image, disk_limit_bytes, "guest image")?;
        if let Some(sd) = snapshot_disk { enforce_disk_limit(sd, disk_limit_bytes, "snapshot disk")?; }
        if let Some(ed) = extra_disk { enforce_disk_limit(ed, disk_limit_bytes, "scratch disk")?; }
        if let Some(parent) = qemu_log.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        let serial_port = free_port()?;
        let qmp_port = free_port()?;
        let mut cmd = Command::new(&qemu);
        let accel_arg = if accel == "whpx" { "whpx,kernel-irqchip=off" } else { accel };
        cmd.arg("-machine").arg("pc")
            .arg("-accel").arg(accel_arg);
        for a in qemu_resource_args(vcpu, memory_mb) { cmd.arg(a); }
        cmd.arg("-display").arg("none").arg("-vga").arg("std").arg("-monitor").arg("none")
            .arg("-rtc").arg("base=localtime").arg("-snapshot")
            .arg("-drive").arg(format!("file={},if=ide,format=qcow2", image.to_string_lossy().replace('\\', "/")))
            .arg("-boot").arg("c")
            .arg("-serial").arg(format!("tcp:127.0.0.1:{},server=on,wait=off", serial_port))
            .arg("-qmp").arg(format!("tcp:127.0.0.1:{},server=on,wait=off", qmp_port));
        let (runtime_port, runtime_listener) = if let Some(mode) = runtime_channel {
            // Host owns the loopback listener; QEMU's chardev is a TCP client with reconnect-ms so
            // host transport drops/reconnects (and fault injection) do not permanently kill the chardev.
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind runtime chardev listener: {}", e))?;
            let port = listener.local_addr().map_err(|e| format!("runtime listener local_addr: {}", e))?.port();
            listener.set_nonblocking(true).map_err(|e| format!("runtime listener nonblocking: {}", e))?;
            for arg in qemu_runtime_channel_args(mode, port) { cmd.arg(arg); }
            (Some(port), Some(listener))
        } else {
            (None, None)
        };
        if let Some(hp) = frida_hostfwd {
            // Isolated user-mode SLIRP with restrict=on: no guest internet access; only loopback hostfwd to guest frida-server.
            cmd.arg("-netdev").arg(format!("user,id=omninet,restrict=on,hostfwd=tcp:127.0.0.1:{}-:27042", hp))
               .arg("-device").arg("e1000,netdev=omninet");
        } else {
            cmd.arg("-nic").arg("none");
        }
        if let Some(sd) = snapshot_disk {
            cmd.arg("-drive").arg(format!("if=none,id=snapdata,file={},format=qcow2", sd.to_string_lossy().replace('\\', "/")))
               .arg("-device").arg("virtio-blk-pci,drive=snapdata");
        }
        if let Some(ed) = extra_disk {
            // Scratch sample disk (FAT32 built from a copy of the host payload); attached read-write so the guest sample can write its own config.
            cmd.arg("-drive").arg(format!("file={},format=raw,if=ide,index=2,media=disk", ed.to_string_lossy().replace('\\', "/")));
        }
        let logf = File::create(qemu_log).map_err(|e| format!("create qemu log: {}", e))?;
        let logf2 = logf.try_clone().map_err(|e| e.to_string())?;
        cmd.stdin(Stdio::null()).stdout(Stdio::from(logf)).stderr(Stdio::from(logf2));
        #[cfg(windows)]
        { use std::os::windows::process::CommandExt; cmd.creation_flags(0x0800_0000); }
        let child = ChildGuard::new(cmd.spawn().map_err(|e| format!("spawn qemu: {}", e))?);
        let qmp = QmpClient::connect(qmp_port, Duration::from_secs(10))?;
        let stream = connect_loopback(serial_port, Duration::from_secs(10))?;
        stream.set_read_timeout(Some(Duration::from_millis(250))).ok();
        let writer = stream.try_clone().map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut boot_log: Vec<String> = Vec::new();
        let deadline = Instant::now() + boot_timeout;
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if Instant::now() > deadline {
                return Err(format!("guest agent did not become ready within {:?}; boot log tail: {}", boot_timeout, boot_log.iter().rev().take(8).cloned().collect::<Vec<_>>().join(" | ")));
            }
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => return Err("serial stream closed before guest agent ready".into()),
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).trim().to_string();
                    if line.is_empty() { continue; }
                    if line.contains(READY_EVENT) { boot_log.push(format!("[agent-ready] {}", line)); break; }
                    if boot_log.len() < 200 { boot_log.push(line); }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => { continue; }
                Err(e) => return Err(format!("serial read before ready: {}", e)),
            }
        }
        Ok(GuestSession { child, qmp, reader, writer, next_id: 1, serial_port, qmp_port, runtime_port, runtime_listener, boot_log, qemu_log: qemu_log.to_path_buf(), runtime_deadline: None })
    }

    pub fn start_image(image: &Path, snapshot_disk: Option<&Path>, qemu_log: &Path, accel: &str, memory_mb: u64, boot_timeout: Duration) -> Result<Self, String> {
        Self::start_image_inner(image, snapshot_disk, None, None, None, qemu_log, accel, default_vcpu(accel), memory_mb, boot_timeout, DEFAULT_VM_DISK_GB)
    }

    pub fn start_image_with_disk(image: &Path, extra_disk: &Path, qemu_log: &Path, accel: &str, memory_mb: u64, boot_timeout: Duration) -> Result<Self, String> {
        Self::start_image_inner(image, None, Some(extra_disk), None, None, qemu_log, accel, default_vcpu(accel), memory_mb, boot_timeout, DEFAULT_VM_DISK_GB)
    }

    pub(crate) fn qmp_type_command(&mut self, cmd: &str) -> Result<(), String> {
        self.qmp.send_qcodes(&["meta_l", "r"], 60)?;
        std::thread::sleep(Duration::from_millis(1300));
        for ch in cmd.chars() {
            let qs = qcodes_for_char(ch).ok_or_else(|| format!("unsupported QMP command character: {:?}", ch))?;
            self.qmp.send_qcodes(&qs, 55)?;
            std::thread::sleep(Duration::from_millis(95));
        }
        self.qmp.send_qcodes(&["ret"], 60)?;
        Ok(())
    }

    pub fn start_image_with_disk_frida(image: &Path, extra_disk: &Path, host_port: u16, qemu_log: &Path, accel: &str, memory_mb: u64, boot_timeout: Duration) -> Result<Self, String> {
        Self::start_image_inner(image, None, Some(extra_disk), Some(host_port), None, qemu_log, accel, default_vcpu(accel), memory_mb, boot_timeout, DEFAULT_VM_DISK_GB)
    }

    /// Start a Windows guest with the WS8 runtime chardev attached (virtio-serial primary or COM2
    /// fallback). The host runtime endpoint is exposed as `GuestSession::runtime_port`.
    pub fn start_image_with_runtime_channel(image: &Path, extra_disk: &Path, mode: RuntimeChannelMode, qemu_log: &Path, accel: &str, memory_mb: u64, boot_timeout: Duration) -> Result<Self, String> {
        Self::start_image_inner(image, None, Some(extra_disk), None, Some(mode), qemu_log, accel, default_vcpu(accel), memory_mb, boot_timeout, DEFAULT_VM_DISK_GB)
    }

    pub(crate) fn start_image_with_limits(image: &Path, qemu_log: &Path, accel: &str, limits: GuestVmLimits) -> Result<Self, String> {
        Self::start_image_inner(image, None, None, None, None, qemu_log, accel, limits.vcpu, limits.memory_mb, limits.runtime, limits.disk_gb)
    }
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf: u32 = 0; let mut bits: u32 = 0;
    for b in s.bytes() {
        let v = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'+' => 62, b'/' => 63, b'=' | b'\n' | b'\r' | b' ' => continue, _ => return Err("invalid base64".into()) };
        buf = (buf << 6) | v as u32; bits += 6;
        if bits >= 8 { bits -= 8; out.push((buf >> bits) as u8); buf &= (1 << bits) - 1; }
    }
    Ok(out)
}

/// Locate an installed Windows guest image (env override, then standard runtime locations relative to exe/cwd).
pub fn find_windows_guest_image() -> Option<PathBuf> {
    for var in ["OMNI_QEMU_IMAGE", "OMNI_WINDOWS_GUEST_IMAGE"] {
        if let Ok(p) = std::env::var(var) { let pb = PathBuf::from(p); if pb.is_file() { return Some(pb); } }
    }
    let rels = [
        "runtime/guest/windows/windows10-pro.qcow2", "runtime/guest/windows/windows10.qcow2",
        "runtime/vm/windows10.qcow2", "data/vm/windows10.qcow2",
        "dist/OmniREStudio_final/runtime/guest/windows/windows10-pro.qcow2",
        "dist/OmniREStudio_final/runtime/guest/windows/windows10.qcow2",
        "../dist/OmniREStudio_final/runtime/guest/windows/windows10-pro.qcow2",
    ];
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            roots.push(d.to_path_buf());
            roots.push(d.join(".."));
            roots.push(d.join("..").join(".."));
            roots.push(d.join("..").join("..").join(".."));
        }
    }
    if let Ok(cwd) = std::env::current_dir() { roots.push(cwd); }
    for root in roots { for rel in rels { let p = root.join(rel); if p.is_file() { return Some(p); } } }
    None
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestArtifact { pub kind: String, pub mime: String, pub path: String, pub size: u64, pub sha256: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestCapabilityReport {
    pub schema_version: u32, pub guest_os: String, pub guest_arch: String, pub accelerator: String,
    pub requested_capability: String, pub adapter: String, pub executed_op: String, pub status: String,
    pub data: serde_json::Value, pub artifact: Option<GuestArtifact>,
    pub warnings: Vec<String>, pub limitations: Vec<String>, pub boot_log_tail: Vec<String>, pub finished_at: String,
}

/// Validate a guest UIA tree payload against the fields required by schemas/uia-tree.v2.schema.json.
pub fn validate_uia_tree_v2(v: &serde_json::Value) -> Result<usize, String> {
    if v.get("schemaVersion").and_then(|x| x.as_u64()) != Some(2) { return Err("UIA tree schemaVersion must be 2".into()); }
    if !v.get("rootHwnd").map(|x| x.is_string()).unwrap_or(false) { return Err("UIA tree rootHwnd must be a string".into()); }
    if !v.get("truncated").map(|x| x.is_boolean()).unwrap_or(false) { return Err("UIA tree truncated must be a boolean".into()); }
    if let Some(w) = v.get("warnings") { if !w.is_array() { return Err("UIA tree warnings must be an array".into()); } }
    let nodes = v.get("nodes").and_then(|x| x.as_array()).ok_or_else(|| "UIA tree nodes must be an array".to_string())?;
    for (i, n) in nodes.iter().enumerate() {
        for k in ["path", "controlType", "name"] {
            if !n.get(k).map(|x| x.is_string()).unwrap_or(false) { return Err(format!("UIA node {} missing required string field '{}'", i, k)); }
        }
    }
    Ok(nodes.len())
}

#[allow(clippy::type_complexity)]
fn win32_window_inventory_fallback(session: &mut GuestSession, work_dir: &Path, warning: String) -> Result<(String, String, String, serde_json::Value, Option<GuestArtifact>, Vec<String>, Vec<String>), String> {
    let v = session.request("window_list", serde_json::json!({})).map_err(|e| format!("window_list fallback: {}", e))?;
    let path = work_dir.join("guest-windows.json");
    fs::write(&path, serde_json::to_string_pretty(&v).unwrap_or_default()).map_err(|e| e.to_string())?;
    let bytes = fs::read(&path).map_err(|e| e.to_string())?;
    let art = GuestArtifact { kind: "guest-window-inventory".into(), mime: "application/json".into(), path: path.to_string_lossy().to_string(), size: bytes.len() as u64, sha256: crate::util::sha256_hex(&bytes) };
    Ok(("win32-enum-windows-fallback".into(), "window_list".into(), "fallback_win32_window_list".into(), v, Some(art), vec![warning], vec!["UIA COM dump unavailable or invalid in this guest; fell back to Win32 EnumWindows inventory (hwnd/pid/title/class/rect/visible), not a UIA control-pattern tree".into()]))
}

/// Boot the installed guest image and execute one capability-specific real guest operation.
/// frida/dynamic capabilities are mapped honestly to Win32 process+module inventory (Frida is not installed in guest).
pub fn run_guest_capability(image: &Path, accel: &str, memory_mb: u64, work_dir: &Path, boot_timeout: Duration, capability: &str, args: &serde_json::Value) -> Result<GuestCapabilityReport, String> {
    let limits = GuestVmLimits { vcpu: default_vcpu(accel), memory_mb, runtime: boot_timeout, disk_gb: DEFAULT_VM_DISK_GB };
    run_guest_capability_with_limits(image, accel, limits, work_dir, capability, args)
}

/// Hardened capability entrypoint: validates effective limits, enforces disk limits on attached
/// images, boots QEMU with the requested vCPU/memory, and caps the whole guest operation by
/// `limits.runtime` (boot timeout + per-request session deadline).
pub fn run_guest_capability_with_limits(image: &Path, accel: &str, limits: GuestVmLimits, work_dir: &Path, capability: &str, args: &serde_json::Value) -> Result<GuestCapabilityReport, String> {
    limits.validate()?;
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let qemu_log = work_dir.join("qemu-guest-action.log");
    let started = Instant::now();
    let mut session = GuestSession::start_image_with_limits(image, &qemu_log, accel, limits)?;
    session.set_runtime_deadline(Some(started + limits.runtime));
    let sys = session.request("sysinfo", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
    let guest_os = sys.get("os").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let guest_arch = sys.get("arch").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let cap = capability.to_lowercase();
    #[allow(clippy::type_complexity)]
    let exec: Result<(String, String, String, serde_json::Value, Option<GuestArtifact>, Vec<String>, Vec<String>), String> = (|| {
        if cap.contains("render") || cap.contains("capture") || cap.contains("screen") {
            let hwnd = args.get("hwnd").and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| { let t = s.trim(); if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) { i64::from_str_radix(h, 16).ok() } else { t.parse::<i64>().ok() } })));
            let req = crate::render_capture::CaptureRequest {
                hwnd,
                backend_preference: args.get("backend").and_then(|v| v.as_str()).map(|s| s.to_string()),
                timeout_ms: args.get("timeoutMs").and_then(|v| v.as_u64()).unwrap_or(1500),
                max_frames: 1,
            };
            let evidence = crate::render_capture::capture_with_fallback(&mut session, &req, work_dir)?;
            let ev_json = serde_json::to_value(&evidence).map_err(|e| format!("serialize render evidence: {}", e))?;
            let ev_path = work_dir.join("render-evidence-v2.json");
            fs::write(&ev_path, serde_json::to_string_pretty(&ev_json).unwrap_or_default()).map_err(|e| e.to_string())?;
            let bytes = fs::read(&ev_path).map_err(|e| e.to_string())?;
            let art = GuestArtifact { kind: "render-frame-evidence-v2".into(), mime: "application/json".into(), path: ev_path.to_string_lossy().to_string(), size: bytes.len() as u64, sha256: crate::util::sha256_hex(&bytes) };
            let fallback = evidence.fallback_used;
            let backend = evidence.backend.clone();
            let coverage = evidence.coverage.clone();
            let executed_op = if fallback { "gdi_fallback_after_l1".to_string() } else if backend == crate::render_capture::BACKEND_DXGI { "dxgi_desktop_capture".to_string() } else { "screen_capture".to_string() };
            let status = if fallback { "fallback_frame".to_string() } else if backend == crate::render_capture::BACKEND_DXGI { "frame_captured".to_string() } else { "guest_captured".to_string() };
            let warnings = evidence.fallback_reason.clone().into_iter().collect::<Vec<String>>();
            let adapter = backend;
            let limitations = evidence.limitations.clone();
            let _ = coverage;
            Ok((adapter, executed_op, status, ev_json, Some(art), warnings, limitations))
        } else if cap.contains("gui") || cap.contains("uia") || cap.contains("window") {
            let uia_args = serde_json::json!({
                "hwnd": args.get("hwnd").cloned().unwrap_or(serde_json::json!(0)),
                "maxDepth": args.get("maxDepth").cloned().unwrap_or(serde_json::json!(12)),
                "maxNodes": args.get("maxNodes").cloned().unwrap_or(serde_json::json!(5000)),
                "timeoutMs": args.get("timeoutMs").cloned().unwrap_or(serde_json::json!(8000)),
            });
            match session.request("uia_dump_tree", uia_args) {
                Ok(v) => match validate_uia_tree_v2(&v) {
                    Ok(node_count) => {
                        let path = work_dir.join("guest-uia-tree.json");
                        fs::write(&path, serde_json::to_string_pretty(&v).unwrap_or_default()).map_err(|e| e.to_string())?;
                        let bytes = fs::read(&path).map_err(|e| e.to_string())?;
                        let art = GuestArtifact { kind: "guest-uia-tree".into(), mime: "application/json".into(), path: path.to_string_lossy().to_string(), size: bytes.len() as u64, sha256: crate::util::sha256_hex(&bytes) };
                        let warnings: Vec<String> = v.get("warnings").and_then(|w| w.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
                        Ok(("uia-com-control-view".into(), "uia_dump_tree".into(), "full_uia".into(), v, Some(art), warnings, vec![
                            format!("UI Automation Control View tree from COM IUIAutomation/CUIAutomation8: {} nodes; bounded maxDepth/maxNodes and worker timeout; truncated flag is authoritative.", node_count),
                            "Read-only UIA property/pattern inspection. Pattern actions are exposed only through uia_invoke with authorized=true for authorized test targets.".into(),
                        ]))
                    }
                    Err(e) => win32_window_inventory_fallback(&mut session, work_dir, format!("UIA tree failed schema validation: {}; fell back to Win32 EnumWindows", e)),
                },
                Err(e) => win32_window_inventory_fallback(&mut session, work_dir, format!("UIA COM dump failed ({}); fell back to Win32 EnumWindows", e)),
            }
        } else if cap.contains("frida") || cap.contains("dynamic") || cap.contains("instrument") {
            let p = session.request("proc_list", serde_json::json!({"limit": 300})).map_err(|e| format!("proc_list: {}", e))?;
            let m = session.request("module_list", serde_json::json!({"limit": 128})).map_err(|e| format!("module_list: {}", e))?;
            let combined = serde_json::json!({ "processes": p, "agentModules": m });
            let path = work_dir.join("guest-procs.json");
            fs::write(&path, serde_json::to_string_pretty(&combined).unwrap_or_default()).map_err(|e| e.to_string())?;
            let bytes = fs::read(&path).map_err(|e| e.to_string())?;
            let art = GuestArtifact { kind: "guest-process-inventory".into(), mime: "application/json".into(), path: path.to_string_lossy().to_string(), size: bytes.len() as u64, sha256: crate::util::sha256_hex(&bytes) };
            Ok(("win32-toolhelp-proc-module".into(), "proc_list+module_list".into(), "partial_not_frida".into(), combined, Some(art), vec!["Frida runtime/frida-server is not installed in the guest; no Frida hooking, instrumentation or API interception was executed".into(), "Only Win32 Toolhelp process/module inventory was executed inside the guest as a native dynamic-probe precursor".into()], vec!["frida-bridge adapter remains partial: real Frida instrumentation requires bundling frida-server inside the guest image".into()]))
        } else {
            let caps = session.request("cap_list", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
            Ok(("guest-agent".into(), "cap_list".into(), "guest_observed".into(), caps, None, Vec::new(), Vec::new()))
        }
    })();
    let boot_tail: Vec<String> = session.boot_log.iter().rev().take(12).cloned().collect::<Vec<_>>().into_iter().rev().collect();
    session.shutdown();
    let (adapter, executed_op, status, data, artifact, warnings, limitations) = exec?;
    Ok(GuestCapabilityReport { schema_version: 1, guest_os, guest_arch, accelerator: accel.into(), requested_capability: capability.into(), adapter, executed_op, status, data, artifact, warnings, limitations, boot_log_tail: boot_tail, finished_at: now_iso() })
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SampleCapture { pub format: String, pub width: u64, pub height: u64, pub bytes: usize, pub sha256: String, pub path: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SampleLoopReport {
    pub schema_version: u32, pub sample_command: String, pub sample_file: String, pub sample_sha256: String, pub injection: String,
    pub guest_os: String, pub guest_arch: String, pub accelerator: String,
    pub status: String, pub launched_pid: Option<u32>, pub launched_name: String,
    pub new_processes: Vec<serde_json::Value>, pub sample_windows: Vec<serde_json::Value>,
    pub capture: Option<SampleCapture>, pub events: Vec<String>,
    pub report_path: String, pub log_path: String, pub finished_at: String,
}


fn sample_log(path: &Path, events: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into();
    events.push(m.clone());
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{}] {}", now_iso(), m);
    }
}

fn qcodes_for_char(ch: char) -> Option<Vec<&'static str>> {
    match ch {
        'a'..='z' => Some(vec![match ch { 'a' => "a", 'b' => "b", 'c' => "c", 'd' => "d", 'e' => "e", 'f' => "f", 'g' => "g", 'h' => "h", 'i' => "i", 'j' => "j", 'k' => "k", 'l' => "l", 'm' => "m", 'n' => "n", 'o' => "o", 'p' => "p", 'q' => "q", 'r' => "r", 's' => "s", 't' => "t", 'u' => "u", 'v' => "v", 'w' => "w", 'x' => "x", 'y' => "y", _ => "z" }]),
        '0'..='9' => Some(vec![match ch { '0' => "0", '1' => "1", '2' => "2", '3' => "3", '4' => "4", '5' => "5", '6' => "6", '7' => "7", '8' => "8", _ => "9" }]),
        ' ' => Some(vec!["spc"]),
        '.' => Some(vec!["dot"]),
        '\\' => Some(vec!["backslash"]),
        '/' => Some(vec!["slash"]),
        '-' => Some(vec!["minus"]),
        '_' => Some(vec!["shift", "minus"]),
        ':' => Some(vec!["shift", "semicolon"]),
        ';' => Some(vec!["semicolon"]),
        '=' => Some(vec!["equal"]),
        ',' => Some(vec!["comma"]),
        _ => None,
    }
}

/// Minimal dynamic collection loop: boot Windows guest, launch a minimal sample via QMP keyboard (Win+R),
/// observe the new process + window through the guest agent, and capture a real guest GDI artifact.
#[allow(clippy::too_many_arguments)]
pub fn run_minimal_sample_loop(
    image: &Path, accel: &str, memory_mb: u64, work_dir: &Path, boot_timeout: Duration,
    launch_commands: &[String], target_stem: &str, sample_info: Option<(&str, &str)>, sample_disk: Option<&Path>,
) -> Result<SampleLoopReport, String> {
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    if launch_commands.is_empty() { return Err("no launch command provided".into()); }
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let log_path = work_dir.join("sample-loop.log");
    let report_path = work_dir.join("sample-loop-report.json");
    let qemu_log = work_dir.join("qemu-sample-loop.log");
    // rotate previous log for this run
    let _ = fs::remove_file(&log_path);
    let mut events: Vec<String> = Vec::new();
    let injection = if sample_disk.is_some() { "scratch FAT32 disk (host payload copy, discarded after loop; guest never sees host folder)" } else { "Run dialog (built-in minimal sample)" };
    sample_log(&log_path, &mut events, format!("sample loop start: launch={:?} target_stem='{}' injection='{}' image={} accel={}", launch_commands, target_stem, injection, image.display(), accel));
    let boot = if let Some(disk) = sample_disk {
        GuestSession::start_image_with_disk(image, disk, &qemu_log, accel, memory_mb, boot_timeout)
    } else {
        GuestSession::start_image(image, None, &qemu_log, accel, memory_mb, boot_timeout)
    };
    let mut session = match boot {
        Ok(x) => x,
        Err(e) => { sample_log(&log_path, &mut events, format!("start_image failed: {}", e)); return Err(e); }
    };
    sample_log(&log_path, &mut events, "guest agent ready");
    session.ping().map_err(|e| format!("ping: {}", e))?;
    let sys = session.request("sysinfo", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
    let guest_os = sys.get("os").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let guest_arch = sys.get("arch").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let base = session.request("proc_list", serde_json::json!({"limit": 500})).map_err(|e| format!("baseline proc_list: {}", e))?;
    let base_pids: std::collections::BTreeSet<u64> = base.get("processes").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|p| p.get("pid").and_then(|v| v.as_u64())).collect()).unwrap_or_default();
    sample_log(&log_path, &mut events, format!("baseline processes={}", base_pids.len()));
    if sample_disk.is_some() { std::thread::sleep(Duration::from_millis(1800)); }
    let mut launched: Option<serde_json::Value> = None;
    let mut typed_command: String = String::new();
    let mut final_procs: Vec<serde_json::Value> = Vec::new();
    for (attempt, cand) in launch_commands.iter().enumerate() {
        if attempt > 0 {
            // close any dialog left by a failed attempt
            let _ = session.qmp.send_qcodes(&["esc"], 50);
            std::thread::sleep(Duration::from_millis(400));
        }
        session.qmp.send_qcodes(&["meta_l", "r"], 60).map_err(|e| format!("send Win+R: {}", e))?;
        std::thread::sleep(Duration::from_millis(1300));
        for ch in cand.chars() {
            let qs = qcodes_for_char(ch).ok_or_else(|| format!("unsupported launch command character: {:?}", ch))?;
            session.qmp.send_qcodes(&qs, 55).map_err(|e| format!("send key {:?}: {}", ch, e))?;
            std::thread::sleep(Duration::from_millis(95));
        }
        session.qmp.send_qcodes(&["ret"], 60).map_err(|e| format!("send Enter: {}", e))?;
        sample_log(&log_path, &mut events, format!("typed Run dialog and pressed Enter: {}", cand));
        typed_command = cand.clone();
        std::thread::sleep(Duration::from_millis(1600));
        let qmp_shot = work_dir.join(format!("qmp-launch-attempt-{}.png", attempt + 1));
        let _ = session.qmp.cmd("screendump", serde_json::json!({"filename": qmp_shot.to_string_lossy().replace('\\', "/"), "format": "png"}));
        let poll_ms: u64 = if launch_commands.len() > 1 { 12000 } else { 5000 };
        let t0 = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(900));
            let after = session.request("proc_list", serde_json::json!({"limit": 500})).unwrap_or(serde_json::Value::Null);
            let procs: Vec<serde_json::Value> = after.get("processes").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let stem_l = target_stem.to_lowercase();
            let found = procs.iter().find(|p| { let n = p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase(); !stem_l.is_empty() && (n.contains(&stem_l) || stem_l.contains(n.trim_end_matches(".exe"))) }).cloned();
            final_procs = procs;
            if let Some(f) = found { launched = Some(f); break; }
            if t0.elapsed() >= Duration::from_millis(poll_ms) { break; }
        }
        if launched.is_some() { break; }
        sample_log(&log_path, &mut events, format!("launch candidate '{}' not detected within polling window", cand));
    }
    let new_processes: Vec<serde_json::Value> = final_procs.iter().filter(|p| p.get("pid").and_then(|v| v.as_u64()).map(|pid| !base_pids.contains(&pid)).unwrap_or(false)).cloned().collect();
    let launched_pid = launched.as_ref().and_then(|p| p.get("pid").and_then(|v| v.as_u64())).map(|v| v as u32);
    let launched_name = launched.as_ref().and_then(|p| p.get("name").and_then(|v| v.as_str())).unwrap_or("").to_string();
    sample_log(&log_path, &mut events, format!("new_processes={} launched_pid={:?} launched_name={}", new_processes.len(), launched_pid, launched_name));
    // Poll for sample windows (Dock shell may take a moment after process start)
    let mut all_windows: Vec<serde_json::Value>;
    let mut sample_windows: Vec<serde_json::Value>;
    let tw = Instant::now();
    loop {
        let wl = session.request("window_list", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
        all_windows = wl.get("windows").and_then(|x| x.as_array()).cloned().unwrap_or_default();
        sample_windows = if let Some(pid) = launched_pid { all_windows.iter().filter(|w| w.get("pid").and_then(|v| v.as_u64()) == Some(pid as u64)).cloned().collect() } else { Vec::new() };
        let has_visible = sample_windows.iter().any(|w| w.get("visible").and_then(|v| v.as_bool()).unwrap_or(false));
        if has_visible || tw.elapsed() >= Duration::from_millis(9000) { break; }
        std::thread::sleep(Duration::from_millis(1000));
    }
    sample_log(&log_path, &mut events, format!("guest windows total={} sample_windows={}", all_windows.len(), sample_windows.len()));
    let target_hwnd = sample_windows.iter().find(|w| w.get("visible").and_then(|v| v.as_bool()).unwrap_or(false)).or_else(|| sample_windows.first()).and_then(|w| w.get("hwnd").and_then(|v| v.as_i64())).unwrap_or(0);
    let mut cap_result: Result<(String, u32, u32, Vec<u8>, i64), String> = Err("no capture attempted".into());
    // Desktop GDI capture first: it includes the DWM-composited frame; a DX/D3D window DC alone often BitBlts black.
    let mut tries: Vec<i64> = vec![0];
    if target_hwnd != 0 { tries.push(target_hwnd); }
    for hwnd_try in tries {
        let label = if hwnd_try == 0 { "desktop-gdi" } else { "sample-window-fallback" };
        match session.request("screen_capture", serde_json::json!({"hwnd": hwnd_try})) {
            Ok(v) => {
                let fmt = v.get("format").and_then(|x| x.as_str()).unwrap_or("bmp").to_string();
                let w = v.get("width").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                let h = v.get("height").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                let b64 = v.get("base64").and_then(|x| x.as_str()).unwrap_or("");
                match b64_decode(b64) {
                    Ok(bytes) if bytes.len() > 64 => { sample_log(&log_path, &mut events, format!("capture via {} ok: {}x{} {} bytes fmt={}", label, w, h, bytes.len(), fmt)); cap_result = Ok((fmt, w, h, bytes, hwnd_try)); break; }
                    Ok(b) => { sample_log(&log_path, &mut events, format!("capture via {} too small ({} bytes)", label, b.len())); cap_result = Err("capture too small".into()); }
                    Err(e) => { sample_log(&log_path, &mut events, format!("capture via {} base64 error: {}", label, e)); cap_result = Err(e); }
                }
            }
            Err(e) => { sample_log(&log_path, &mut events, format!("capture via {} failed: {}", label, e)); cap_result = Err(e); }
        }
    }
    let capture = match cap_result {
        Ok((fmt, w, h, bytes, hwnd)) => {
            let ext = if fmt == "png" { "png" } else { "bmp" };
            // remove stale capture files of the other format
            let _ = fs::remove_file(work_dir.join(if ext == "png" { "sample-capture.bmp" } else { "sample-capture.png" }));
            let path = work_dir.join(format!("sample-capture.{}", ext));
            fs::write(&path, &bytes).map_err(|e| e.to_string())?;
            sample_log(&log_path, &mut events, format!("capture saved: {} (hwnd={})", path.display(), hwnd));
            Some(SampleCapture { format: fmt, width: w as u64, height: h as u64, bytes: bytes.len(), sha256: crate::util::sha256_hex(&bytes), path: path.to_string_lossy().to_string() })
        }
        Err(e) => { sample_log(&log_path, &mut events, format!("all capture attempts failed: {}", e)); None }
    };
    let status = if capture.is_some() && launched_pid.is_some() { "captured" } else if capture.is_some() { "captured_no_process_match" } else if launched_pid.is_some() { "collected_gui_only" } else { "sample_not_detected" };
    session.shutdown();
    let (sample_file, sample_sha256) = sample_info.map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or_default();
    let report = SampleLoopReport {
        schema_version: 1, sample_command: typed_command, sample_file, sample_sha256, injection: injection.to_string(),
        guest_os, guest_arch, accelerator: accel.into(), status: status.into(),
        launched_pid, launched_name, new_processes, sample_windows, capture, events,
        report_path: report_path.to_string_lossy().to_string(), log_path: log_path.to_string_lossy().to_string(), finished_at: now_iso(),
    };
    let _ = fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default());
    Ok(report)
}

/// Boot a Windows/Linux full-disk guest image and verify the agent via ping + sysinfo.
pub fn run_guest_image_probe(image: &Path, accel: &str, memory_mb: u64, work_dir: &Path, boot_timeout: Duration) -> Result<GuestSelfTestReport, String> {
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let qemu_log = work_dir.join("qemu-image-probe.log");
    let prog = work_dir.join("progress.log");
    let _ = fs::write(&prog, format!("[{}] start_image begin image={} accel={}\n", now_iso(), image.display(), accel));
    let mut session = match GuestSession::start_image(image, None, &qemu_log, accel, memory_mb, boot_timeout) { Ok(x) => { let _ = fs::write(&prog, format!("[{}] start_image ready (agent handshake)\n", now_iso())); x }, Err(e) => { let _ = fs::write(&prog, format!("[{}] start_image FAILED: {}\n", now_iso(), e)); return Err(e); } };
    let mut steps = Vec::new();
    let mut guest_os = String::new(); let mut guest_arch = String::new(); let mut kernel_rel = String::new(); let mut protocol = 0u32;
    let t = Instant::now();
    match session.ping() { Ok(_) => steps.push(step("guest.ping", "Guest Agent ping over QEMU serial", "passed", "pong=true", t)), Err(e) => steps.push(step("guest.ping", "Guest Agent ping over QEMU serial", "failed", e, t)) }
    let t = Instant::now();
    match session.request("sysinfo", serde_json::json!({})) {
        Ok(v) => {
            guest_os = v.get("os").and_then(|x| x.as_str()).unwrap_or("").to_string();
            guest_arch = v.get("arch").and_then(|x| x.as_str()).unwrap_or("").to_string();
            kernel_rel = v.get("kernel").and_then(|x| x.as_str()).unwrap_or("?").to_string();
            protocol = v.get("protocol").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let ok = !guest_os.is_empty();
            steps.push(step("guest.sysinfo", "Guest OS / arch", if ok { "passed" } else { "failed" }, format!("os={} arch={} kernel={} protocol={}", guest_os, guest_arch, kernel_rel, protocol), t));
        }
        Err(e) => steps.push(step("guest.sysinfo", "Guest OS / arch", "failed", e, t)),
    }
    // Windows guest capability probes (real guest-side Win32 operations via serial agent contract).
    if guest_os == "windows" {
        let t = Instant::now();
        match session.request("proc_list", serde_json::json!({"limit": 300})) {
            Ok(v) => { let n = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0); steps.push(step("windows.proc_list", "Win32 Toolhelp process inventory", if n > 0 { "passed" } else { "failed" }, format!("processes={}", n), t)); }
            Err(e) => steps.push(step("windows.proc_list", "Win32 Toolhelp process inventory", "failed", e, t)),
        }
        let t = Instant::now();
        match session.request("module_list", serde_json::json!({"limit": 128})) {
            Ok(v) => { let n = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0); let pid = v.get("pid").and_then(|x| x.as_u64()).unwrap_or(0); steps.push(step("windows.module_list", "Win32 Toolhelp module inventory (agent process)", if n > 0 { "passed" } else { "failed" }, format!("pid={} modules={}", pid, n), t)); }
            Err(e) => steps.push(step("windows.module_list", "Win32 Toolhelp module inventory (agent process)", "failed", e, t)),
        }
        let t = Instant::now();
        match session.request("window_list", serde_json::json!({})) {
            Ok(v) => { let n = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0); steps.push(step("windows.window_list", "Win32 EnumWindows GUI inventory", "passed", format!("windows={}", n), t)); }
            Err(e) => steps.push(step("windows.window_list", "Win32 EnumWindows GUI inventory", "failed", e, t)),
        }
        let t = Instant::now();
        match session.request("screen_capture", serde_json::json!({"hwnd": 0})) {
            Ok(v) => {
                let fmt = v.get("format").and_then(|x| x.as_str()).unwrap_or("unknown").to_string();
                let w = v.get("width").and_then(|x| x.as_u64()).unwrap_or(0); let h = v.get("height").and_then(|x| x.as_u64()).unwrap_or(0);
                let b64 = v.get("base64").and_then(|x| x.as_str()).unwrap_or("");
                match b64_decode(b64) {
                    Ok(bytes) if bytes.len() > 64 => {
                        let path = work_dir.join(format!("guest-screen.{}", if fmt == "png" { "png" } else { "bmp" }));
                        match fs::write(&path, &bytes) {
                            Ok(_) => steps.push(step("windows.screen_capture", "Win32 GDI screen capture inside guest", if w >= 640 && h >= 480 { "passed" } else { "failed" }, format!("{}x{} {} bytes -> {}", w, h, bytes.len(), path.display()), t)),
                            Err(e) => steps.push(step("windows.screen_capture", "Win32 GDI screen capture inside guest", "failed", format!("write capture: {}", e), t)),
                        }
                    }
                    Ok(bytes) => steps.push(step("windows.screen_capture", "Win32 GDI screen capture inside guest", "failed", format!("decoded image too small: {} bytes", bytes.len()), t)),
                    Err(e) => steps.push(step("windows.screen_capture", "Win32 GDI screen capture inside guest", "failed", e, t)),
                }
            }
            Err(e) => steps.push(step("windows.screen_capture", "Win32 GDI screen capture inside guest", "failed", e, t)),
        }
    }
    let _ = fs::write(&prog, format!("[{}] steps done total={} failed={}\n", now_iso(), steps.len(), steps.iter().filter(|s| s.status != "passed").count()));
    let boot_tail: Vec<String> = session.boot_log.iter().rev().take(12).cloned().collect::<Vec<_>>().into_iter().rev().collect();
    session.shutdown();
    let _ = fs::write(&prog, format!("[{}] shutdown complete\n", now_iso()));
    let any_failed = steps.iter().any(|s| s.status != "passed");
    let fail_why = steps.iter().find(|x| x.status != "passed").map(|x| format!("{}: {}", x.id, x.detail)).unwrap_or_default();
    let report = GuestSelfTestReport {
        overall: if any_failed { "failed".into() } else { "passed".into() }, backend: "qemu".into(), accelerator: accel.into(),
        guest_os, guest_arch, kernel: kernel_rel, protocol, snapshot_rollback_verified: false, snapshots: String::new(),
        steps, boot_log_tail: boot_tail, qemu_log: qemu_log.to_string_lossy().to_string(), finished_at: now_iso(),
    };
    let _ = fs::write(work_dir.join("report.json"), serde_json::to_string_pretty(&report).unwrap_or_default());
    if any_failed { Err(format!("guest image agent probe failed ({}); log={}", fail_why, qemu_log.display())) } else { Ok(report) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initramfs_is_valid_newc_cpio() {
        let img = build_initramfs(b"\x7fELF-test-agent");
        assert!(img.starts_with(b"070701"));
        assert!(img.windows(10).any(|w| w == b"TRAILER!!!"));
        assert_eq!(img.len() % 512, 0);
        assert!(img.windows(4).any(|w| w == b"init"));
        assert!(img.windows(11).any(|w| w == b"dev/console"));
    }
}


#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct UiaTestReport {
    pub schema_version: u32, pub status: String, pub app_file: String, pub app_sha256: String,
    pub guest_os: String, pub guest_arch: String, pub accelerator: String,
    pub window_hwnd: Option<i64>, pub window_title: String, pub node_count: usize, pub truncated: bool,
    pub button_path: Option<String>, pub checkbox_path: Option<String>,
    pub unauthorized_refused: bool, pub invoke_ok: bool, pub toggle_ok: bool,
    pub status_after_invoke: String, pub status_after_toggle: String,
    pub initial_tree_path: String, pub after_invoke_tree_path: String, pub after_toggle_tree_path: String,
    pub report_path: String, pub warnings: Vec<String>, pub limitations: Vec<String>, pub events: Vec<String>, pub finished_at: String,
}

fn uia_test_log(log_path: &Path, events: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into(); events.push(m.clone());
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(log_path) { let _ = writeln!(f, "[{}] {}", now_iso(), m); }
}

/// Regression loop for WS3: launch the self-authored Win32 UIA test app in the isolated guest, dump the UIA tree,
/// exercise authorized UIA actions, re-dump and verify observable state transitions.
pub fn run_guest_uia_test(image: &Path, accel: &str, memory_mb: u64, work_dir: &Path, boot_timeout: Duration, app_path: &Path) -> Result<UiaTestReport, String> {
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    if !app_path.is_file() { return Err(format!("UIA test app not found: {}", app_path.display())); }
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let log_path = work_dir.join("uia-test.log"); let _ = fs::remove_file(&log_path);
    let report_path = work_dir.join("uia-test-report.json");
    let qemu_log = work_dir.join("qemu-uia-test.log");
    let disk_path = work_dir.join("uia-test-disk.img");
    let empty_payload = work_dir.join("uia-payload-empty");
    let _ = fs::remove_dir_all(&empty_payload); fs::create_dir_all(&empty_payload).map_err(|e| e.to_string())?;
    let app_file = app_path.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_else(|| "uia-test-app.exe".into());
    let app_bytes = fs::read(app_path).map_err(|e| format!("read UIA test app: {}", e))?;
    let app_sha256 = crate::util::sha256_hex(&app_bytes);
    let mut events = Vec::new();
    uia_test_log(&log_path, &mut events, format!("uia regression start: app={} sha256={}", app_file, app_sha256));
    let disk_name = "uia-test-app.exe".to_string();
    let (disk_size, _files, _) = crate::sample_disk::create_sample_fat_disk_with_extras(&empty_payload, &[(app_path.to_path_buf(), disk_name.clone())], &[], &disk_path)?;
    uia_test_log(&log_path, &mut events, format!("scratch FAT32 disk {} MB with self-authored UIA test app", disk_size / 1048576));
    let mut session = match GuestSession::start_image_with_disk(image, &disk_path, &qemu_log, accel, memory_mb, boot_timeout) {
        Ok(s) => s,
        Err(e) => { let _ = fs::remove_file(&disk_path); let _ = fs::remove_dir_all(&empty_payload); return Err(e); }
    };
    let sys = session.request("sysinfo", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
    let guest_os = sys.get("os").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let guest_arch = sys.get("arch").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let _ = session.ping();
    std::thread::sleep(Duration::from_millis(1500));
    session.qmp_type_command("d:\\uia-test-app.exe")?;
    uia_test_log(&log_path, &mut events, "typed Run dialog command: d:\\uia-test-app.exe");
    let mut window_hwnd: Option<i64> = None; let mut window_title = String::new(); let mut window_pid: Option<u64> = None;
    let tw = Instant::now();
    while tw.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(900));
        let wl = session.request("window_list", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
        if let Some(arr) = wl.get("windows").and_then(|x| x.as_array()) {
            if let Some(w) = arr.iter().find(|w| w.get("title").and_then(|t| t.as_str()).map(|t| t.contains("OmniRE UIA Test App")).unwrap_or(false)) {
                window_hwnd = w.get("hwnd").and_then(|x| x.as_i64());
                window_title = w.get("title").and_then(|x| x.as_str()).unwrap_or("").to_string();
                window_pid = w.get("pid").and_then(|x| x.as_u64());
                break;
            }
        }
    }
    uia_test_log(&log_path, &mut events, format!("app window hwnd={:?} pid={:?} title={}", window_hwnd, window_pid, window_title));
    let initial_path = work_dir.join("uia-tree-initial.json");
    let after_invoke_path = work_dir.join("uia-tree-after-invoke.json");
    let after_toggle_path = work_dir.join("uia-tree-after-toggle.json");
    let mut node_count = 0usize; let mut truncated = false; let mut button_path: Option<String> = None; let mut checkbox_path: Option<String> = None;
    let mut unauthorized_refused = false; let mut invoke_ok = false; let mut toggle_ok = false;
    let mut status_after_invoke = String::new(); let mut status_after_toggle = String::new();
    let mut warnings: Vec<String> = Vec::new();
    let limitations: Vec<String> = vec!["UI Automation Control View traversal only; bounded maxDepth=12 and maxNodes=5000 with worker timeout; truncated=true whenever limits cut descendants.".into(),
        "Pattern actions are restricted to explicitly authorized test windows (uia_invoke requires authorized=true; hwnd=0 rejected); never run actions against third-party targets without authorization.".into()];
    let mut status = "fallback_win32_window_list".to_string();
    if let Some(hwnd) = window_hwnd {
        match session.request("uia_dump_tree", serde_json::json!({"hwnd": hwnd, "maxDepth": 12, "maxNodes": 5000, "timeoutMs": 8000})) {
            Ok(tree) => match validate_uia_tree_v2(&tree) {
                Ok(n) => {
                    node_count = n; truncated = tree.get("truncated").and_then(|x| x.as_bool()).unwrap_or(false);
                    if let Some(ws) = tree.get("warnings").and_then(|x| x.as_array()) { warnings.extend(ws.iter().filter_map(|x| x.as_str().map(|s| s.to_string()))); }
                    let _ = fs::write(&initial_path, serde_json::to_string_pretty(&tree).unwrap_or_default());
                    let nodes = tree.get("nodes").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                    let find_path = |ct: &str, needle: &str| nodes.iter().find(|n| n.get("controlType").and_then(|x| x.as_str()) == Some(ct) && n.get("name").and_then(|x| x.as_str()).map(|s| s.contains(needle)).unwrap_or(false)).and_then(|n| n.get("path").and_then(|x| x.as_str()).map(|s| s.to_string()));
                    button_path = find_path("Button", "Invoke Me");
                    checkbox_path = find_path("CheckBox", "Enable Option");
                    let initial_status = nodes.iter().filter(|n| n.get("controlType").and_then(|x| x.as_str()) == Some("Text")).filter_map(|n| n.get("name").and_then(|x| x.as_str())).find(|s| s.starts_with("status:" )).unwrap_or("").to_string();
                    uia_test_log(&log_path, &mut events, format!("initial UIA dump nodes={} truncated={} button={:?} checkbox={:?} status='{}'", n, truncated, button_path, checkbox_path, initial_status));
                    status = "partial_uia".into();
                    if let (Some(bp), Some(cp)) = (button_path.clone(), checkbox_path.clone()) {
                        // Negative authorization check: must refuse without authorized=true.
                        let refused = session.request("uia_invoke", serde_json::json!({"hwnd": hwnd, "path": bp, "action": "invoke", "authorized": false}));
                        unauthorized_refused = refused.is_err();
                        uia_test_log(&log_path, &mut events, format!("unauthorized uia_invoke refused={}", unauthorized_refused));
                        if unauthorized_refused {
                            if session.request("uia_invoke", serde_json::json!({"hwnd": hwnd, "path": bp, "action": "invoke", "authorized": true})).is_ok() {
                                invoke_ok = true; std::thread::sleep(Duration::from_millis(550));
                                if let Ok(t2) = session.request("uia_dump_tree", serde_json::json!({"hwnd": hwnd, "maxDepth": 12, "maxNodes": 5000, "timeoutMs": 8000})) {
                                    let _ = fs::write(&after_invoke_path, serde_json::to_string_pretty(&t2).unwrap_or_default());
                                    status_after_invoke = t2.get("nodes").and_then(|x| x.as_array()).map(|a| a.iter().filter(|n| n.get("controlType").and_then(|x| x.as_str()) == Some("Text")).filter_map(|n| n.get("name").and_then(|x| x.as_str())).find(|s| s.starts_with("status:")).unwrap_or("").to_string()).unwrap_or_default();
                                }
                            }
                            if session.request("uia_invoke", serde_json::json!({"hwnd": hwnd, "path": cp, "action": "toggle", "authorized": true})).is_ok() {
                                toggle_ok = true; std::thread::sleep(Duration::from_millis(550));
                                if let Ok(t3) = session.request("uia_dump_tree", serde_json::json!({"hwnd": hwnd, "maxDepth": 12, "maxNodes": 5000, "timeoutMs": 8000})) {
                                    let _ = fs::write(&after_toggle_path, serde_json::to_string_pretty(&t3).unwrap_or_default());
                                    status_after_toggle = t3.get("nodes").and_then(|x| x.as_array()).map(|a| a.iter().filter(|n| n.get("controlType").and_then(|x| x.as_str()) == Some("Text")).filter_map(|n| n.get("name").and_then(|x| x.as_str())).find(|s| s.starts_with("status:")).unwrap_or("").to_string()).unwrap_or_default();
                                }
                            }
                            if invoke_ok && toggle_ok && status_after_invoke.contains("invoked") && status_after_toggle.contains("toggled") { status = "full_uia".into(); }
                        }
                    }
                    uia_test_log(&log_path, &mut events, format!("final status={} invoke_ok={} toggle_ok={} status_after_invoke='{}' status_after_toggle='{}'", status, invoke_ok, toggle_ok, status_after_invoke, status_after_toggle));
                }
                Err(e) => { warnings.push(format!("UIA tree failed schema validation: {}; fell back to Win32 window list", e)); let _ = session.request("window_list", serde_json::json!({})); }
            },
            Err(e) => { warnings.push(format!("UIA COM dump failed: {}; fell back to Win32 window list", e)); let _ = session.request("window_list", serde_json::json!({})); }
        }
    } else {
        warnings.push("UIA test app window was not detected in the guest window list; fell back to Win32 window list".into());
    }
    let boot_tail: Vec<String> = session.boot_log.iter().rev().take(8).cloned().collect::<Vec<_>>().into_iter().rev().collect();
    session.shutdown();
    let _ = fs::remove_file(&disk_path); let _ = fs::remove_dir_all(&empty_payload);
    let report = UiaTestReport { schema_version: 2, status, app_file, app_sha256, guest_os, guest_arch, accelerator: accel.into(), window_hwnd, window_title, node_count, truncated, button_path, checkbox_path, unauthorized_refused, invoke_ok, toggle_ok, status_after_invoke, status_after_toggle, initial_tree_path: initial_path.to_string_lossy().to_string(), after_invoke_tree_path: after_invoke_path.to_string_lossy().to_string(), after_toggle_tree_path: after_toggle_path.to_string_lossy().to_string(), report_path: report_path.to_string_lossy().to_string(), warnings, limitations, events, finished_at: now_iso() };
    let _ = fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default());
    let _ = boot_tail;
    Ok(report)
}

#[cfg(test)]
mod uia_tests {
    use super::*;

    #[test]
    fn uia_tree_schema_validator_accepts_and_rejects() {
        let good = serde_json::json!({"schemaVersion": 2, "rootHwnd": "0x10", "truncated": false, "warnings": [], "nodes": [{"path": "0", "controlType": "Window", "name": "Test"}]});
        assert_eq!(validate_uia_tree_v2(&good).unwrap(), 1);
        let bad_schema = serde_json::json!({"schemaVersion": 1, "rootHwnd": "0x10", "truncated": false, "nodes": []});
        assert!(validate_uia_tree_v2(&bad_schema).is_err());
        let bad_node = serde_json::json!({"schemaVersion": 2, "rootHwnd": "0x10", "truncated": false, "nodes": [{"path": "0"}]});
        assert!(validate_uia_tree_v2(&bad_node).unwrap_err().contains("controlType"));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn spawn_sleeper() -> Child {
        #[cfg(windows)]
        {
            Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn ping sleeper")
        }
        #[cfg(unix)]
        {
            Command::new("sleep").arg("30").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn sleep sleeper")
        }
    }

    fn pid_alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let out = Command::new("tasklist").args(["/FI", &format!("PID eq {}", pid), "/FO", "CSV", "/NH"]).output();
            match out {
                Ok(o) => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    text.lines().any(|l| l.split(',').nth(1).map(|s| s.trim().trim_matches('"') == pid.to_string()).unwrap_or(false))
                }
                Err(_) => false,
            }
        }
        #[cfg(target_os = "linux")]
        {
            Path::new(&format!("/proc/{}", pid)).exists()
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            Command::new("kill").args(["-0", &pid.to_string()]).status().map(|s| s.success()).unwrap_or(false)
        }
    }

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        (server, client)
    }

    #[test]
    fn child_guard_terminate_is_idempotent_and_reaps_child() {
        let child = spawn_sleeper();
        let pid = child.id();
        assert!(pid_alive(pid));
        let mut guard = ChildGuard::new(child);
        guard.terminate_and_wait();
        assert!(!guard.is_active());
        assert!(!pid_alive(pid), "child {} still alive after terminate_and_wait", pid);
        guard.terminate_and_wait(); // explicit cleanup followed by Drop must not double-kill/fail
        drop(guard);
        assert!(!pid_alive(pid));
    }

    #[test]
    fn child_guard_drop_on_early_return_kills_and_reaps_child() {
        let child = spawn_sleeper();
        let pid = child.id();
        {
            let _guard = ChildGuard::new(child);
            // simulate an early `?` return: guard drops here without explicit cleanup
        }
        assert!(!pid_alive(pid), "child {} leaked after early return drop", pid);
    }

    #[test]
    fn guest_session_drop_kills_child_process() {
        let child = spawn_sleeper();
        let pid = child.id();
        let (qmp_server, qmp_client) = socket_pair();
        let (serial_server, serial_client) = socket_pair();
        let session = GuestSession {
            child: ChildGuard::new(child),
            qmp: QmpClient { reader: BufReader::new(qmp_server.try_clone().unwrap()), writer: qmp_server, next_id: 1 },
            reader: BufReader::new(serial_server),
            writer: serial_client,
            next_id: 1,
            serial_port: 0,
            qmp_port: 0,
            runtime_port: None,
            runtime_listener: None,
            boot_log: Vec::new(),
            qemu_log: PathBuf::new(),
            runtime_deadline: None,
        };
        drop(session);
        assert!(!pid_alive(pid), "GuestSession Drop did not terminate QEMU child {}", pid);
        drop(qmp_client);
    }

    #[test]
    fn vm_limits_validate_and_resource_args_flow_to_qemu() {
        let valid = GuestVmLimits { vcpu: 4, memory_mb: 1536, runtime: Duration::from_secs(30), disk_gb: 32 };
        assert!(valid.validate().is_ok());
        assert!(GuestVmLimits { vcpu: 0, ..valid }.validate().is_err());
        assert!(GuestVmLimits { memory_mb: 128, ..valid }.validate().unwrap_err().contains("memory_mb"));
        assert!(GuestVmLimits { runtime: Duration::from_millis(500), ..valid }.validate().unwrap_err().contains("runtime"));
        assert!(GuestVmLimits { disk_gb: 0, ..valid }.validate().is_err());
        let args = qemu_resource_args(valid.vcpu, valid.memory_mb);
        assert_eq!(args, vec!["-m".to_string(), "1536".to_string(), "-smp".to_string(), "4".to_string()]);
        let base = std::env::temp_dir().join(format!("omni-vm-disk-limit-{}", std::process::id()));
        let _ = fs::create_dir_all(&base);
        let p = base.join("disk.img");
        fs::write(&p, vec![0u8; 2048]).unwrap();
        assert!(enforce_disk_limit(&p, 1024, "test disk").unwrap_err().contains("DISK_LIMIT_EXCEEDED"));
        assert!(enforce_disk_limit(&p, 4096, "test disk").is_ok());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn host_reader_rejects_oversized_frame_and_clears_buffer() {
        assert_eq!(MAX_FRAME_BYTES, studio_guest::MAX_FRAME_BYTES);
        let mut acc: Vec<u8> = Vec::new();
        append_guest_frame_bytes(&mut acc, b"1234", 8).unwrap();
        assert_eq!(acc, b"1234");
        let err = append_guest_frame_bytes(&mut acc, b"56789", 8).unwrap_err();
        assert!(err.contains("MAX_FRAME_BYTES"), "{}", err);
        assert!(acc.is_empty(), "oversized frame must clear accumulated buffer");
    }

    #[cfg(windows)]
    #[test]
    fn child_guard_assigns_qemu_child_to_kill_on_close_job() {
        let child = spawn_sleeper();
        let pid = child.id();
        let guard = ChildGuard::new(child);
        assert!(guard.job_assigned(), "ChildGuard must assign Windows child to KILL_ON_JOB_CLOSE job (pid {})", pid);
        drop(guard);
        assert!(!pid_alive(pid), "child {} should be gone after guard drop", pid);
    }

    #[cfg(windows)]
    #[test]
    fn job_object_kill_on_close_terminates_assigned_process() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        assert!(pid_alive(pid));
        let mut job = win_job::WinJobObject::create_kill_on_close().expect("create Job Object");
        job.assign(&child).expect("assign sleeper to Job Object");
        // Close the last Job handle without calling ChildGuard: KILL_ON_JOB_CLOSE must terminate it.
        job.close();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut reaped = false;
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => { reaped = true; break; }
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        if !reaped {
            let _ = child.kill();
        }
        let _ = child.wait();
        if !reaped {
            panic!("sleeper {} survived Job Object KILL_ON_JOB_CLOSE", pid);
        }
        assert!(!pid_alive(pid), "sleeper {} still listed after job close", pid);
    }

    /// Helper executed only in a child test process spawned by the host-crash test below.
    /// It creates a Job Object with KILL_ON_JOB_CLOSE, assigns a long-lived sleeper, writes the
    /// sleeper PID to a rendezvous file, then sleeps until the parent abruptly kills this process.
    #[cfg(windows)]
    #[test]
    #[allow(clippy::zombie_processes)] // sleeper is intentionally kept alive while the parent kills this helper host
    fn job_helper_child_host_crash() {
        if std::env::var("OMNI_JOB_HELPER_CHILD").ok().as_deref() != Some("1") {
            return;
        }
        let pid_file = std::env::var("OMNI_JOB_HELPER_PIDFILE").expect("OMNI_JOB_HELPER_PIDFILE");
        let child = spawn_sleeper();
        let job = win_job::WinJobObject::create_kill_on_close().expect("helper create job");
        job.assign(&child).expect("helper assign child");
        let tmp = format!("{}.tmp", pid_file);
        fs::write(&tmp, child.id().to_string()).expect("helper write pid file");
        fs::rename(&tmp, &pid_file).expect("helper publish pid file");
        // Keep the job and child handles alive until the parent terminates this helper process.
        loop {
            std::thread::sleep(Duration::from_millis(500));
            std::hint::black_box((&job, &child));
        }
    }

    #[cfg(windows)]
    #[test]
    fn job_object_reaps_child_when_host_process_is_abruptly_killed() {
        let exe = std::env::current_exe().expect("current test exe");
        let dir = std::env::temp_dir().join(format!("omni-job-host-crash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let pid_file = dir.join("grandchild.pid");
        let mut helper = Command::new(&exe)
            .arg("job_helper_child_host_crash")
            .arg("--nocapture")
            .env("OMNI_JOB_HELPER_CHILD", "1")
            .env("OMNI_JOB_HELPER_PIDFILE", &pid_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn helper test process");
        let write_deadline = Instant::now() + Duration::from_secs(10);
        let mut grandchild_pid: Option<u32> = None;
        while Instant::now() < write_deadline {
            if let Ok(text) = fs::read_to_string(&pid_file) {
                if let Ok(pid) = text.trim().parse::<u32>() {
                    grandchild_pid = Some(pid);
                    break;
                }
            }
            if let Ok(Some(status)) = helper.try_wait() {
                panic!("helper exited before publishing grandchild pid: {:?}", status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid = grandchild_pid.expect("helper did not publish grandchild pid");
        assert!(pid_alive(pid), "grandchild {} should be alive before helper crash", pid);

        // Abruptly terminate the helper (TerminateProcess): no Rust Drop, no ChildGuard cleanup.
        helper.kill().expect("terminate helper process");
        let _ = helper.wait();

        // The kernel closes the helper's Job handle -> KILL_ON_JOB_CLOSE kills the grandchild.
        let reaped_deadline = Instant::now() + Duration::from_secs(5);
        while pid_alive(pid) && Instant::now() < reaped_deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let still_alive = pid_alive(pid);
        if still_alive {
            let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).status();
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(!still_alive, "grandchild {} leaked after helper host process was abruptly killed", pid);
    }
    #[test]
    fn runtime_channel_args_are_loopback_only_and_support_virtio_and_com2() {
        let virtio = qemu_runtime_channel_args(RuntimeChannelMode::VirtioSerial, 41234);
        assert!(virtio.iter().any(|a| a.contains("socket,id=omni_rt,host=127.0.0.1,port=41234,reconnect-ms=500")));
        assert!(virtio.windows(2).any(|w| w[0] == "-device" && w[1] == "virtio-serial-pci"));
        assert!(virtio.windows(2).any(|w| w[0] == "-device" && w[1] == "virtserialport,chardev=omni_rt,name=omni-runtime"));
        assert!(!virtio.iter().any(|a| a.contains("hostfwd") || a == "-nic" || a.contains("user,")));

        let com2 = qemu_runtime_channel_args(RuntimeChannelMode::Com2, 41235);
        assert!(com2.iter().any(|a| a.contains("socket,id=omni_rt,host=127.0.0.1,port=41235,reconnect-ms=500")));
        assert!(com2.windows(2).any(|w| w[0] == "-serial" && w[1] == "chardev:omni_rt"));
        assert!(!com2.iter().any(|a| a.contains("hostfwd") || a == "-nic" || a.contains("user,")));
        assert!(!com2.iter().any(|a| a.contains("virtio-serial-pci")));
    }

}
