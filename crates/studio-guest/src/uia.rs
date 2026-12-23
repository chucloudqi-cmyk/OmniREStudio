#![cfg(windows)]
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::core::{BSTR, Interface, IUnknown};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::UI::Accessibility::{
    CUIAutomation8, IUIAutomation, IUIAutomationElement, IUIAutomationExpandCollapsePattern, IUIAutomationInvokePattern,
    IUIAutomationSelectionItemPattern, IUIAutomationTogglePattern, IUIAutomationTreeWalker, IUIAutomationValuePattern,
    UIA_PATTERN_ID, UIA_ExpandCollapsePatternId, UIA_InvokePatternId, UIA_SelectionItemPatternId, UIA_TogglePatternId, UIA_ValuePatternId,
};

const DEFAULT_MAX_DEPTH: usize = 12;
const DEFAULT_MAX_NODES: usize = 5000;
const DEFAULT_TIMEOUT_MS: u64 = 8000;

fn arg_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let t = s.trim();
            if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).ok()
            } else {
                t.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

fn parse_hwnd(args: &Value) -> usize {
    args.get("hwnd").and_then(arg_u64).unwrap_or(0) as usize
}

fn control_type_name(id: u32) -> String {
    let name = match id {
        50000 => "Button", 50001 => "Calendar", 50002 => "CheckBox", 50003 => "ComboBox", 50004 => "Edit",
        50005 => "Hyperlink", 50006 => "Image", 50007 => "ListItem", 50008 => "List", 50009 => "Menu",
        50010 => "MenuBar", 50011 => "MenuItem", 50012 => "ProgressBar", 50013 => "RadioButton", 50014 => "ScrollBar",
        50015 => "Slider", 50016 => "Spinner", 50017 => "StatusBar", 50018 => "Tab", 50019 => "TabItem",
        50020 => "Text", 50021 => "ToolBar", 50022 => "ToolTip", 50023 => "Tree", 50024 => "TreeItem",
        50025 => "Custom", 50026 => "Group", 50027 => "Thumb", 50028 => "DataGrid", 50029 => "DataItem",
        50030 => "Document", 50031 => "SplitButton", 50032 => "Window", 50033 => "Pane", 50034 => "Header",
        50035 => "HeaderItem", 50036 => "Table", 50037 => "TitleBar", 50038 => "Separator", 50039 => "SemanticZoom",
        50040 => "AppBar", _ => return format!("ControlType({})", id),
    };
    name.to_string()
}

const PATTERN_IDS: &[(u32, &str)] = &[
    (10000, "Invoke"), (10001, "Selection"), (10002, "Value"), (10003, "RangeValue"), (10004, "Scroll"),
    (10005, "ExpandCollapse"), (10006, "Grid"), (10007, "GridItem"), (10008, "MultipleView"), (10009, "Window"),
    (10010, "SelectionItem"), (10011, "Dock"), (10012, "Table"), (10013, "TableItem"), (10014, "Text"),
    (10015, "Toggle"), (10016, "Transform"), (10017, "ScrollItem"), (10018, "LegacyIAccessible"), (10019, "ItemContainer"),
    (10020, "VirtualizedItem"), (10021, "SynchronizedInput"), (10022, "ObjectModel"), (10023, "Annotation"), (10024, "Text2"),
    (10025, "Styles"), (10026, "Spreadsheet"), (10027, "SpreadsheetItem"), (10028, "TextChild"), (10029, "Drag"),
    (10030, "DropTarget"), (10031, "TextEdit"), (10032, "CustomNavigation"),
];

fn bstr_string(r: windows::core::Result<windows::core::BSTR>) -> String {
    r.map(|b| b.to_string()).unwrap_or_default()
}

unsafe fn element_json(el: &IUIAutomationElement, path: &str, warnings: &mut Vec<String>) -> Value {
    let control_type = match el.CurrentControlType() { Ok(v) => control_type_name(v.0), Err(e) => { if warnings.len() < 32 { warnings.push(format!("{}: CurrentControlType failed: {}", path, e)); } "Unknown".into() } };
    let name = bstr_string(el.CurrentName());
    let automation_id = bstr_string(el.CurrentAutomationId());
    let class_name = bstr_string(el.CurrentClassName());
    let rect = el.CurrentBoundingRectangle().map(|r| vec![r.left as f64, r.top as f64, r.right as f64, r.bottom as f64]).unwrap_or_default();
    let enabled = el.CurrentIsEnabled().map(|b| b.0 != 0).unwrap_or(false);
    let offscreen = el.CurrentIsOffscreen().map(|b| b.0 != 0).unwrap_or(false);
    let mut patterns: Vec<&str> = Vec::new();
    for (id, pname) in PATTERN_IDS {
        if let Ok(p) = el.GetCurrentPattern(UIA_PATTERN_ID(*id)) {
            if !p.as_raw().is_null() { patterns.push(pname); }
        }
    }
    json!({
        "path": path,
        "controlType": control_type,
        "name": name,
        "automationId": automation_id,
        "className": class_name,
        "boundingRect": rect,
        "enabled": enabled,
        "offscreen": offscreen,
        "patterns": patterns
    })
}

struct DumpState { nodes: Vec<Value>, truncated: bool, max_depth: usize, max_nodes: usize, warnings: Vec<String>, depth_truncated: bool, node_truncated: bool }

unsafe fn walk(walker: &IUIAutomationTreeWalker, elem: &IUIAutomationElement, path: &str, depth: usize, st: &mut DumpState) {
    if st.nodes.len() >= st.max_nodes { st.truncated = true; st.node_truncated = true; return; }
    st.nodes.push(element_json(elem, path, &mut st.warnings));
    if depth >= st.max_depth {
        if let Ok(child) = walker.GetFirstChildElement(elem) {
            if !child.as_raw().is_null() { st.truncated = true; st.depth_truncated = true; }
        }
        return;
    }
    let mut idx: usize = 0;
    let mut next = walker.GetFirstChildElement(elem);
    loop {
        let child = match next { Ok(c) if !c.as_raw().is_null() => c, _ => break };
        if st.nodes.len() >= st.max_nodes { st.truncated = true; st.node_truncated = true; break; }
        let child_path = format!("{}/{}", path, idx);
        walk(walker, &child, &child_path, depth + 1, st);
        idx += 1;
        next = walker.GetNextSiblingElement(&child);
    }
}

fn child_at(walker: &IUIAutomationTreeWalker, parent: &IUIAutomationElement, index: usize) -> Result<IUIAutomationElement, String> {
    unsafe {
        let mut cur = match walker.GetFirstChildElement(parent) { Ok(c) if !c.as_raw().is_null() => c, _ => return Err(format!("uia path child index {} not found (no children)", index)) };
        for _ in 0..index {
            cur = match walker.GetNextSiblingElement(&cur) { Ok(c) if !c.as_raw().is_null() => c, _ => return Err(format!("uia path child index {} out of range", index)) };
        }
        Ok(cur)
    }
}

unsafe fn resolve_path(walker: &IUIAutomationTreeWalker, root: &IUIAutomationElement, path: &str) -> Result<IUIAutomationElement, String> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || parts[0] != "0" { return Err(format!("invalid uia path '{}': must start with 0 (root)", path)); }
    let mut cur = root.clone();
    for seg in &parts[1..] {
        let idx: usize = seg.parse().map_err(|_| format!("invalid uia path segment '{}'", seg))?;
        cur = child_at(walker, &cur, idx)?;
    }
    Ok(cur)
}

// ---------------------------------------------------------------------------
// Bounded COM worker pool (M3 hard-debt fix).
//
// The legacy implementation spawned a fresh OS thread for every UIA call and detached it on
// timeout, so a hung provider could accumulate unbounded detached COM threads. The pool below
// owns a fixed number of worker threads and a bounded pending-job queue. A hung call occupies at
// most one fixed worker slot until it returns; no additional threads are ever created on timeout.
// Callers time out independently, cancelling queued work when possible and returning an explicit
// bounded-pool error when all capacity is saturated.
// ---------------------------------------------------------------------------

pub const DEFAULT_UIA_WORKER_POOL_SIZE: usize = 2;
pub const MAX_UIA_WORKER_POOL_SIZE: usize = 4;
pub const DEFAULT_UIA_MAX_PENDING_JOBS: usize = 8;

type UiaJob = Box<dyn FnOnce() + Send + 'static>;

struct QueuedUiaJob {
    cancel: Arc<AtomicBool>,
    run: UiaJob,
}

#[derive(Default)]
struct UiaPoolState {
    queue: VecDeque<QueuedUiaJob>,
    active: usize,
    completed: u64,
    timed_out: u64,
    cancelled_before_start: u64,
    rejected_full: u64,
}

struct UiaPoolInner {
    worker_count: usize,
    max_pending: usize,
    state: Mutex<UiaPoolState>,
    cv: Condvar,
}

#[derive(Clone)]
struct UiaPool {
    inner: Arc<UiaPoolInner>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UiaPoolStats {
    workers: usize,
    max_pending: usize,
    active: usize,
    queued: usize,
    completed: u64,
    timed_out: u64,
    cancelled_before_start: u64,
    rejected_full: u64,
}

fn bounded_worker_count(requested: usize) -> usize {
    requested.clamp(1, MAX_UIA_WORKER_POOL_SIZE)
}

impl UiaPool {
    fn new(workers: usize, max_pending: usize) -> Self {
        let worker_count = bounded_worker_count(workers);
        let inner = Arc::new(UiaPoolInner {
            worker_count,
            max_pending: max_pending.max(1),
            state: Mutex::new(UiaPoolState::default()),
            cv: Condvar::new(),
        });
        for idx in 0..worker_count {
            let inner_c = Arc::clone(&inner);
            let _ = std::thread::Builder::new()
                .name(format!("uia-worker-{}", idx))
                .spawn(move || uia_worker_loop(inner_c));
        }
        Self { inner }
    }

    fn submit_raw(&self, run: UiaJob, cancel: Arc<AtomicBool>) -> Result<(), String> {
        let mut st = self.inner.state.lock().map_err(|_| "uia_worker_pool_poisoned: pool state mutex poisoned".to_string())?;
        if st.queue.len() >= self.inner.max_pending {
            st.rejected_full += 1;
            return Err(format!(
                "uia_worker_pool_exhausted: {} bounded UIA worker(s) and {} queued job(s) already saturated; refusing to spawn unbounded COM threads",
                self.inner.worker_count, self.inner.max_pending
            ));
        }
        st.queue.push_back(QueuedUiaJob { cancel, run });
        self.inner.cv.notify_one();
        Ok(())
    }

    /// Remove a job that is still queued (not yet dispatched). Returns true if removed.
    fn cancel_queued(&self, cancel: &Arc<AtomicBool>) -> bool {
        if let Ok(mut st) = self.inner.state.lock() {
            if let Some(pos) = st.queue.iter().position(|j| Arc::ptr_eq(&j.cancel, cancel)) {
                st.queue.remove(pos);
                st.cancelled_before_start += 1;
                return true;
            }
        }
        false
    }

    fn stats(&self) -> UiaPoolStats {
        match self.inner.state.lock() {
            Ok(st) => UiaPoolStats {
                workers: self.inner.worker_count,
                max_pending: self.inner.max_pending,
                active: st.active,
                queued: st.queue.len(),
                completed: st.completed,
                timed_out: st.timed_out,
                cancelled_before_start: st.cancelled_before_start,
                rejected_full: st.rejected_full,
            },
            Err(_) => UiaPoolStats {
                workers: self.inner.worker_count,
                max_pending: self.inner.max_pending,
                active: 0,
                queued: 0,
                completed: 0,
                timed_out: 0,
                cancelled_before_start: 0,
                rejected_full: 0,
            },
        }
    }

    fn run<T: Send + 'static>(
        &self,
        timeout: Duration,
        f: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<(T, u64), String> {
        let (tx, rx) = mpsc::channel::<Result<T, String>>();
        let cancel = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let cancel_job = Arc::clone(&cancel);
        let started_job = Arc::clone(&started);
        let job: UiaJob = Box::new(move || {
            if cancel_job.load(Ordering::SeqCst) {
                let _ = tx.send(Err("uia_worker_cancelled_before_start: job cancelled while queued".to_string()));
                return;
            }
            started_job.store(true, Ordering::SeqCst);
            let res = run_com_job(f);
            let _ = tx.send(res);
        });
        let t0 = Instant::now();
        self.submit_raw(job, Arc::clone(&cancel))?;
        match rx.recv_timeout(timeout) {
            Ok(Ok(v)) => Ok((v, t0.elapsed().as_millis() as u64)),
            Ok(Err(e)) => Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                cancel.store(true, Ordering::SeqCst);
                // Race: the worker may have completed between timeout and flagging cancellation.
                match rx.try_recv() {
                    Ok(Ok(v)) => return Ok((v, t0.elapsed().as_millis() as u64)),
                    Ok(Err(e)) => return Err(e),
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => {
                        return Err("uia_worker_cancelled_before_start: pooled worker dropped cancelled job".to_string());
                    }
                }
                let was_started = started.load(Ordering::SeqCst);
                let removed_queued = if was_started { false } else { self.cancel_queued(&cancel) };
                if let Ok(mut st) = self.inner.state.lock() {
                    st.timed_out += 1;
                }
                if !was_started || removed_queued {
                    Err(format!(
                        "uia_worker_timeout: COM UIA job exceeded {} ms while queued/cancelling; cancelled before COM dispatch (bounded pool size {})",
                        timeout.as_millis(), self.inner.worker_count
                    ))
                } else {
                    Err(format!(
                        "uia_worker_timeout: COM UIA worker exceeded {} ms; pooled worker slot remains occupied until the call returns (worker threads bounded to {})",
                        timeout.as_millis(), self.inner.worker_count
                    ))
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("uia_worker_pool_disconnected: pooled UIA worker terminated without returning a result (panic or process teardown)".to_string())
            }
        }
    }
}

fn run_com_job<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize(); }
        }
    }
    let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    match init {
        Ok(()) => {
            let _guard = ComGuard;
            f()
        }
        Err(e) => Err(format!("CoInitializeEx(MTA) failed: {}", e)),
    }
}

fn uia_worker_loop(inner: Arc<UiaPoolInner>) {
    loop {
        let job = {
            let mut st = match inner.state.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            loop {
                if let Some(job) = st.queue.pop_front() {
                    if job.cancel.load(Ordering::SeqCst) {
                        st.cancelled_before_start += 1;
                        continue;
                    }
                    st.active += 1;
                    break job;
                }
                st = match inner.cv.wait(st) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
        };
        let QueuedUiaJob { run, .. } = job;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
        if let Ok(mut st) = inner.state.lock() {
            st.active = st.active.saturating_sub(1);
            st.completed += 1;
        }
    }
}

fn global_uia_pool() -> &'static UiaPool {
    static POOL: OnceLock<UiaPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let requested = std::env::var("OMNI_UIA_WORKER_POOL_SIZE")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_UIA_WORKER_POOL_SIZE);
        UiaPool::new(requested, DEFAULT_UIA_MAX_PENDING_JOBS)
    })
}

fn with_com<T: Send + 'static>(timeout: Duration, f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<(T, u64), String> {
    global_uia_pool().run(timeout, f)
}

fn create_automation() -> Result<IUIAutomation, String> {
    unsafe { CoCreateInstance(&CUIAutomation8, None::<&IUnknown>, CLSCTX_INPROC_SERVER).map_err(|e| format!("CoCreateInstance(CUIAutomation8) failed: {}", e)) }
}

/// Dump a bounded UI Automation Control View tree for a window (or the desktop root when hwnd == 0).
pub fn dump_tree(args: &Value) -> Result<Value, String> {
    let hwnd = parse_hwnd(args);
    let max_depth = args.get("maxDepth").and_then(arg_u64).unwrap_or(DEFAULT_MAX_DEPTH as u64).clamp(1, 32) as usize;
    let max_nodes = args.get("maxNodes").and_then(arg_u64).unwrap_or(DEFAULT_MAX_NODES as u64).clamp(1, 20_000) as usize;
    let timeout_ms = args.get("timeoutMs").and_then(arg_u64).unwrap_or(DEFAULT_TIMEOUT_MS).clamp(200, 30_000);
    let (data, elapsed_ms) = with_com(Duration::from_millis(timeout_ms), move || {
        let automation = create_automation()?;
        let walker = unsafe { automation.ControlViewWalker().map_err(|e| format!("ControlViewWalker failed: {}", e))? };
        let root = unsafe {
            if hwnd == 0 { automation.GetRootElement().map_err(|e| format!("GetRootElement failed: {}", e))? }
            else { automation.ElementFromHandle(HWND(hwnd as isize)).map_err(|e| format!("ElementFromHandle(0x{:x}) failed: {}", hwnd, e))? }
        };
        let mut st = DumpState { nodes: Vec::new(), truncated: false, max_depth, max_nodes, warnings: Vec::new(), depth_truncated: false, node_truncated: false };
        unsafe { walk(&walker, &root, "0", 0, &mut st); }
        if st.depth_truncated { st.warnings.push(format!("maxDepth {} reached; deeper descendants omitted (truncated=true)", max_depth)); }
        if st.node_truncated { st.warnings.push(format!("maxNodes {} reached; remaining nodes omitted (truncated=true)", max_nodes)); }
        let mut out = json!({
            "schemaVersion": 2,
            "rootHwnd": format!("0x{:x}", hwnd),
            "nodes": st.nodes,
            "truncated": st.truncated,
            "warnings": st.warnings,
            "backend": "uia-com",
            "controlView": true,
            "maxDepth": max_depth,
            "maxNodes": max_nodes,
            "workerTimedOut": false
        });
        if let Some(o) = out.as_object_mut() { o.insert("nodeCount".into(), json!(o.get("nodes").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0))); }
        Ok(out)
    })?;
    let mut out = data;
    if let Some(o) = out.as_object_mut() {
        o.insert("durationMs".into(), json!(elapsed_ms));
        o.insert("workerPool".into(), json!({
            "bounded": true,
            "workers": global_uia_pool().stats().workers,
            "maxPending": DEFAULT_UIA_MAX_PENDING_JOBS
        }));
    }
    Ok(out)
}

/// Perform a bounded UIA pattern action on a node path. Only allowed for explicitly authorized test targets.
pub fn invoke(args: &Value) -> Result<Value, String> {
    if std::env::var("OMNI_UIA_DENY_ACTIONS").ok().as_deref() == Some("1") {
        return Err("uia_invoke_refused: actions disabled by OMNI_UIA_DENY_ACTIONS=1".into());
    }
    if args.get("authorized").and_then(|v| v.as_bool()) != Some(true) {
        return Err("uia_invoke_refused: requires authorized=true for an authorized test target; use uia_dump_tree for read-only inspection".into());
    }
    let hwnd = parse_hwnd(args);
    if hwnd == 0 { return Err("uia_invoke requires a concrete test window hwnd (hwnd=0 is not allowed)".into()); }
    let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("0").to_string();
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("invoke").to_string();
    let value = args.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let timeout_ms = args.get("timeoutMs").and_then(arg_u64).unwrap_or(DEFAULT_TIMEOUT_MS).clamp(200, 30_000);
    if !matches!(action.as_str(), "invoke" | "toggle" | "select" | "expand" | "collapse" | "setValue") {
        return Err(format!("unsupported uia action '{}' (allowed: invoke, toggle, select, expand, collapse, setValue)", action));
    }
    let action_c = action.clone();
    let path_c = path.clone();
    let (data, elapsed_ms) = with_com(Duration::from_millis(timeout_ms), move || {
        let automation = create_automation()?;
        let walker = unsafe { automation.ControlViewWalker().map_err(|e| format!("ControlViewWalker failed: {}", e))? };
        let root = unsafe { automation.ElementFromHandle(HWND(hwnd as isize)).map_err(|e| format!("ElementFromHandle(0x{:x}) failed: {}", hwnd, e))? };
        let elem = unsafe { resolve_path(&walker, &root, &path_c)? };
        unsafe {
            match action_c.as_str() {
                "invoke" => { let p: IUIAutomationInvokePattern = elem.GetCurrentPatternAs(UIA_InvokePatternId).map_err(|e| format!("InvokePattern unavailable: {}", e))?; p.Invoke().map_err(|e| format!("Invoke failed: {}", e))?; }
                "toggle" => { let p: IUIAutomationTogglePattern = elem.GetCurrentPatternAs(UIA_TogglePatternId).map_err(|e| format!("TogglePattern unavailable: {}", e))?; p.Toggle().map_err(|e| format!("Toggle failed: {}", e))?; }
                "select" => { let p: IUIAutomationSelectionItemPattern = elem.GetCurrentPatternAs(UIA_SelectionItemPatternId).map_err(|e| format!("SelectionItemPattern unavailable: {}", e))?; p.Select().map_err(|e| format!("Select failed: {}", e))?; }
                "expand" => { let p: IUIAutomationExpandCollapsePattern = elem.GetCurrentPatternAs(UIA_ExpandCollapsePatternId).map_err(|e| format!("ExpandCollapsePattern unavailable: {}", e))?; p.Expand().map_err(|e| format!("Expand failed: {}", e))?; }
                "collapse" => { let p: IUIAutomationExpandCollapsePattern = elem.GetCurrentPatternAs(UIA_ExpandCollapsePatternId).map_err(|e| format!("ExpandCollapsePattern unavailable: {}", e))?; p.Collapse().map_err(|e| format!("Collapse failed: {}", e))?; }
                "setValue" => { let p: IUIAutomationValuePattern = elem.GetCurrentPatternAs(UIA_ValuePatternId).map_err(|e| format!("ValuePattern unavailable: {}", e))?; let b = BSTR::from(value.as_str()); p.SetValue(&b).map_err(|e| format!("SetValue failed: {}", e))?; }
                _ => return Err(format!("unsupported uia action '{}'", action_c)),
            }
        }
        Ok(json!({"schemaVersion": 2, "rootHwnd": format!("0x{:x}", hwnd), "path": path_c, "action": action_c, "performed": true, "warnings": []}))
    })?;
    let mut out = data;
    if let Some(o) = out.as_object_mut() { o.insert("durationMs".into(), json!(elapsed_ms)); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uia_arg_parsing_and_control_type_names() {
        assert_eq!(arg_u64(&json!("0x2a")), Some(42));
        assert_eq!(parse_hwnd(&json!({"hwnd": "0x10"})), 16);
        assert_eq!(control_type_name(50000), "Button");
        assert_eq!(control_type_name(50032), "Window");
        assert_eq!(control_type_name(59999), "ControlType(59999)");
    }

    #[test]
    fn uia_worker_pool_size_is_hard_bounded() {
        assert_eq!(bounded_worker_count(0), 1);
        assert_eq!(bounded_worker_count(2), 2);
        assert_eq!(bounded_worker_count(999), MAX_UIA_WORKER_POOL_SIZE);
        const { assert!(DEFAULT_UIA_WORKER_POOL_SIZE <= MAX_UIA_WORKER_POOL_SIZE); }
    }

    #[test]
    fn uia_pool_bounds_queue_and_rejects_when_saturated() {
        let pool = UiaPool::new(1, 2);
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        pool.submit_raw(Box::new(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(3));
        }), Arc::new(AtomicBool::new(false))).unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).expect("first job should start");

        let mut queued = Vec::new();
        for _ in 0..2 {
            let (tx, rx) = mpsc::channel::<()>();
            pool.submit_raw(Box::new(move || { let _ = tx.send(()); }), Arc::new(AtomicBool::new(false))).unwrap();
            queued.push(rx);
        }
        let err = pool.submit_raw(Box::new(|| {}), Arc::new(AtomicBool::new(false))).unwrap_err();
        assert!(err.contains("uia_worker_pool_exhausted"), "{}", err);
        let st = pool.stats();
        assert_eq!(st.workers, 1);
        assert_eq!(st.max_pending, 2);
        assert_eq!(st.active, 1);
        assert_eq!(st.queued, 2);
        assert_eq!(st.rejected_full, 1);

        release_tx.send(()).unwrap();
        for rx in queued {
            rx.recv_timeout(Duration::from_secs(2)).expect("queued job should complete");
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && pool.stats().completed < 3 {
            std::thread::sleep(Duration::from_millis(10));
        }
        let st2 = pool.stats();
        assert_eq!(st2.workers, 1, "pool must never grow past its configured worker bound");
        assert_eq!(st2.completed, 3);
    }

    #[test]
    fn uia_pool_timeout_keeps_slot_bounded_and_recovers_without_spawning() {
        let pool = UiaPool::new(1, 2);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let timeout_err = pool.run(Duration::from_millis(80), move || -> Result<(), String> {
            let _ = release_rx.recv_timeout(Duration::from_secs(3));
            Ok(())
        }).unwrap_err();
        assert!(timeout_err.contains("uia_worker_timeout"), "{}", timeout_err);
        assert!(timeout_err.contains("bounded to 1"), "{}", timeout_err);
        let st = pool.stats();
        assert_eq!(st.workers, 1);
        assert_eq!(st.active, 1);
        assert!(st.timed_out >= 1);

        // While the single worker is still blocked in COM, another call must not spawn a thread:
        // it times out queued/cancelled or sees saturation, never increasing worker count.
        let queued_err = pool.run(Duration::from_millis(60), || Ok(123u32)).unwrap_err();
        assert!(queued_err.contains("uia_worker_timeout"), "{}", queued_err);
        let st2 = pool.stats();
        assert_eq!(st2.workers, 1);
        assert_eq!(st2.queued, 0, "timed-out queued job must be removed from the queue");
        assert!(st2.cancelled_before_start >= 1, "stats={:?}", st2);

        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut recovered = false;
        while Instant::now() < deadline {
            if let Ok((v, _)) = pool.run(Duration::from_millis(250), || Ok(7u32)) {
                if v == 7 { recovered = true; break; }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(recovered, "pool must recover once the hung COM call returns");
        assert_eq!(pool.stats().workers, 1, "recovery must reuse the existing bounded pool");
    }

    #[test]
    fn uia_invoke_requires_authorization_before_com() {
        let err = invoke(&json!({"hwnd": "0x1", "path": "0/0", "action": "invoke", "authorized": false})).unwrap_err();
        assert!(err.contains("uia_invoke_refused"));
        let err2 = invoke(&json!({"hwnd": 0, "path": "0", "action": "invoke", "authorized": true})).unwrap_err();
        assert!(err2.contains("concrete test window"));
    }
}
