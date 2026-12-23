#![cfg(windows)]
use serde_json::{json, Value};
use std::sync::mpsc;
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

fn with_com<T: Send + 'static>(timeout: Duration, f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<(T, u64), String> {
    let (tx, rx) = mpsc::channel();
    let t0 = Instant::now();
    std::thread::spawn(move || {
        let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let res = match init {
            Ok(()) => {
                let r = f();
                unsafe { CoUninitialize(); }
                r
            }
            Err(e) => Err(format!("CoInitializeEx(MTA) failed: {}", e)),
        };
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(v)) => Ok((v, t0.elapsed().as_millis() as u64)),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(format!("uia_worker_timeout: COM UIA worker exceeded {} ms; background thread detached", timeout.as_millis())),
    }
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
    if let Some(o) = out.as_object_mut() { o.insert("durationMs".into(), json!(elapsed_ms)); }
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
    fn uia_invoke_requires_authorization_before_com() {
        let err = invoke(&json!({"hwnd": "0x1", "path": "0/0", "action": "invoke", "authorized": false})).unwrap_err();
        assert!(err.contains("uia_invoke_refused"));
        let err2 = invoke(&json!({"hwnd": 0, "path": "0", "action": "invoke", "authorized": true})).unwrap_err();
        assert!(err2.contains("concrete test window"));
    }
}
