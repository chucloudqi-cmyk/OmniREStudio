param(
  [string]$Exe = "",
  [string]$DataDir = "",
  [string]$BaselinePath = "",
  [string]$OutDir = "",
  [string]$QAViewport = "980x640@2.0",
  [string]$Lang = "zh",
  [switch]$UpdateBaseline
)
$ErrorActionPreference='Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if(-not $Exe){ $Exe = Join-Path $repo "target\release\OmniREStudio.exe" }
if(-not (Test-Path $Exe)){ throw "release executable not found: $Exe (pass -Exe)" }
if(-not $DataDir){ $DataDir = Join-Path $repo "target\ui-visual\data" }
if(-not (Test-Path $DataDir)){ throw "data directory not found: $DataDir (pass -DataDir with a tested case)" }
if(-not $BaselinePath){ $BaselinePath = Join-Path $repo "docs\evidence\ui-visual\baseline.json" }
if(-not $OutDir){ $OutDir = Join-Path $repo "target\ui-visual\current" }
$Exe = [IO.Path]::GetFullPath($Exe); $DataDir = [IO.Path]::GetFullPath($DataDir); $BaselinePath = [IO.Path]::GetFullPath($BaselinePath); $OutDir = [IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force -Path $OutDir, (Split-Path $BaselinePath -Parent), (Join-Path $DataDir "config") | Out-Null
Add-Type -AssemblyName System.Drawing
$cs = @"
using System; using System.Collections.Generic; using System.Drawing; using System.Drawing.Imaging; using System.Runtime.InteropServices; using System.Security.Cryptography; using System.Text; using System.Threading;
public class UiVisualCapture {
 [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
 [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
 [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
 [DllImport("user32.dll")] public static extern bool GetWindowThreadProcessId(IntPtr h, out uint pid);
 public delegate bool EnumWindowsProc(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr l);
 [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
 [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
 public static IntPtr FindMainWindow(int pid) {
   IntPtr best = IntPtr.Zero; int bestArea = 0;
   EnumWindows(delegate(IntPtr h, IntPtr l) {
     uint wp; GetWindowThreadProcessId(h, out wp);
     if((int)wp == pid && IsWindowVisible(h)) { RECT r; GetWindowRect(h, out r); int a = (r.Right-r.Left)*(r.Bottom-r.Top); if(a > bestArea && a > 40000) { best = h; bestArea = a; } }
     return true;
   }, IntPtr.Zero);
   return best;
 }
 public static void Focus(IntPtr h) {
   ShowWindow(h, 5); SetWindowPos(h, new IntPtr(-1), 0, 0, 0, 0, 0x0003);
   SetForegroundWindow(h); Thread.Sleep(180);
 }
 public static string CaptureClient(IntPtr h, string file) {
   Focus(h); SetCursorPos(2, 2); Thread.Sleep(320);
   RECT cr; GetClientRect(h, out cr); POINT p = new POINT(); ClientToScreen(h, ref p);
   int w = cr.Right - cr.Left, ht = cr.Bottom - cr.Top;
   using(Bitmap bmp = new Bitmap(w, ht)) { using(Graphics g = Graphics.FromImage(bmp)) { g.CopyFromScreen(p.X, p.Y, 0, 0, new Size(w, ht)); } bmp.Save(file, ImageFormat.Png); }
   return w + "x" + ht;
 }
 public static string[] AnalyzeRegions(string file, string spec) {
   List<string> list = new List<string>();
   using(Bitmap full = new Bitmap(file)) {
     foreach(string part in spec.Split(new char[]{(char)59}, StringSplitOptions.RemoveEmptyEntries)) {
       string[] q = part.Split((char)58); string name = q[0]; string[] a = q[1].Split((char)44);
       int x = Int32.Parse(a[0]), y = Int32.Parse(a[1]), w = Int32.Parse(a[2]), ht = Int32.Parse(a[3]);
       if(x < 0 || y < 0 || x + w > full.Width || y + ht > full.Height) { list.Add(name + "|OUT_OF_BOUNDS|0|0|0|" + w + "x" + ht); continue; }
       using(Bitmap cut = full.Clone(new Rectangle(x, y, w, ht), PixelFormat.Format32bppArgb)) {
         BitmapData bd = cut.LockBits(new Rectangle(0, 0, w, ht), ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
         try {
           int stride = Math.Abs(bd.Stride); byte[] bytes = new byte[stride * ht]; Marshal.Copy(bd.Scan0, bytes, 0, bytes.Length);
           using(SHA256 sha = SHA256.Create()) { byte[] hash = sha.ComputeHash(bytes); string hex = BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
             double sr = 0, sg = 0, sb = 0; int n = 0;
             for(int yy = 0; yy < ht; yy++) for(int xx = 0; xx < w; xx++) { int i = yy * stride + xx * 4; sb += bytes[i]; sg += bytes[i+1]; sr += bytes[i+2]; n++; }
             list.Add(name + "|" + hex + "|" + (sr/n).ToString("F1", System.Globalization.CultureInfo.InvariantCulture) + "|" + (sg/n).ToString("F1", System.Globalization.CultureInfo.InvariantCulture) + "|" + (sb/n).ToString("F1", System.Globalization.CultureInfo.InvariantCulture) + "|" + w + "x" + ht);
           }
         } finally { cut.UnlockBits(bd); }
       }
     }
   }
   return list.ToArray();
 }
}
"@
Add-Type -TypeDefinition $cs -ReferencedAssemblies @("System.Drawing","System.Core")
[UiVisualCapture]::SetProcessDPIAware() | Out-Null
$cases = @(
  @{ id="home-dark"; page="home"; theme="dark" },
  @{ id="workbench-dark"; page="workbench"; theme="dark" },
  @{ id="behavior-dark"; page="behavior"; theme="dark" },
  @{ id="evidence-dark"; page="evidence"; theme="dark" },
  @{ id="runtime-dark"; page="runtime"; theme="dark" },
  @{ id="agent-dark"; page="agent"; theme="dark" },
  @{ id="home-light"; page="home"; theme="light" },
  @{ id="workbench-light"; page="workbench"; theme="light" }
)
$logical = $QAViewport.Split("@")[0].ToLowerInvariant() -split "x"
$logicalW = [double]$logical[0]; $logicalH = [double]$logical[1]
$cfgPath = Join-Path $DataDir "config\ui.json"
$origCfg = if(Test-Path $cfgPath){ [IO.File]::ReadAllText($cfgPath) } else { $null }
$env:OMNI_STUDIO_DATA_DIR = $DataDir
$env:OMNI_STUDIO_LANG = $Lang
$env:OMNI_STUDIO_NO_AUTOSTART = "1"
$env:OMNI_STUDIO_QA_VIEWPORT = $QAViewport
Remove-Item Env:OMNI_STUDIO_SMOKE_MS,Env:OMNI_STUDIO_SEARCH,Env:OMNI_STUDIO_START_VIEW -ErrorAction SilentlyContinue
$utf8 = New-Object System.Text.UTF8Encoding($false)
$baseline = $null
if((Test-Path $BaselinePath) -and -not $UpdateBaseline){ $baseline = [IO.File]::ReadAllText($BaselinePath) | ConvertFrom-Json }
$results = @(); $failed = 0
try {
  foreach($case in $cases) {
    $cfg = if($origCfg){ $origCfg | ConvertFrom-Json } else { [pscustomobject]@{ schemaVersion=1; language="zh"; density="comfortable"; theme="dark"; layout=[pscustomobject]@{}; reportDir=""; qemuPath=""; guestImagePath=""; guestTransport="virtio-serial"; modelProfilesPath=""; ghidraHome=""; noWeb=$true } }
    $cfg.language = $Lang; $cfg.theme = $case.theme; $cfg.density = "comfortable"
    if(-not $cfg.layout){ $cfg.layout = [pscustomobject]@{} }
    $cfg.layout | Add-Member -NotePropertyName leftNavCollapsed -NotePropertyValue $false -Force
    $cfg.layout | Add-Member -NotePropertyName rightInspectorCollapsed -NotePropertyValue $false -Force
    $cfg.layout | Add-Member -NotePropertyName bottomPanelVisible -NotePropertyValue $true -Force
    $cfg.layout | Add-Member -NotePropertyName bottomPanelHeight -NotePropertyValue 180.0 -Force
    $cfg.layout | Add-Member -NotePropertyName inspectorWidth -NotePropertyValue 300.0 -Force
    [IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 8), $utf8)
    $env:OMNI_STUDIO_START_VIEW = $case.page
    $p = Start-Process -FilePath $Exe -PassThru
    $h = [IntPtr]::Zero
    for($i=0; $i -lt 100; $i++){ Start-Sleep -Milliseconds 200; $p.Refresh(); if($p.HasExited){ break }; $h = [UiVisualCapture]::FindMainWindow($p.Id); if($h -ne [IntPtr]::Zero){ break } }
    if($h -eq [IntPtr]::Zero){ throw "window not found for $($case.id)" }
    Start-Sleep -Milliseconds 2600
    $png = Join-Path $OutDir ($case.id + ".png")
    $size = [UiVisualCapture]::CaptureClient($h, $png)
    $parts = $size.Split("x"); $cw = [int]$parts[0]; $ch = [int]$parts[1]
    $sx = $cw / $logicalW; $sy = $ch / $logicalH
    function Get-RegionRect([double]$lx,[double]$ly,[double]$lw,[double]$lh){ return @([int][math]::Round($lx*$sx),[int][math]::Round($ly*$sy),[int][math]::Round($lw*$sx),[int][math]::Round($lh*$sy)) }
    $regions = [ordered]@{}
    $regions["topbar"] = Get-RegionRect 0 0 $logicalW 52
    # The compact bottom dock overlays the lower rail at short viewports and contains
    # live timestamps, so the stable region is the upper icon rail only (52..500 logical).
    $regions["nav"] = Get-RegionRect 0 52 56 448
    $regions["header"] = Get-RegionRect 56 52 ($logicalW - 56) 96
    $regions["statusbar"] = Get-RegionRect 0 ($logicalH - 24) $logicalW 24
    $spec = @(); foreach($k in $regions.Keys){ $r=$regions[$k]; $spec += ($k + ":" + ($r -join ",")) }
    $lines = [UiVisualCapture]::AnalyzeRegions($png, ($spec -join ";"))
    $cur = [ordered]@{}; foreach($line in $lines){ $q=$line.Split("|"); $cur[$q[0]] = [ordered]@{ sha256=$q[1]; meanRgb=@([double]$q[2],[double]$q[3],[double]$q[4]); pixels=$q[5]; logicalRect=(@($regions[$q[0]]) -join ",") } }
    $caseResult = [ordered]@{ id=$case.id; page=$case.page; theme=$case.theme; language=$Lang; viewport=$QAViewport; clientSize=$size; screenshot=("target/ui-visual/current/" + $case.id + ".png"); regions=$cur }
    if($UpdateBaseline -or -not $baseline){ $results += $caseResult; Write-Output ("captured " + $case.id + " " + $size) }
    else {
      $expected = $baseline.cases | Where-Object { $_.id -eq $case.id } | Select-Object -First 1
      if(-not $expected){ Write-Output ("MISSING_BASELINE " + $case.id); $failed++ }
      else {
        $ok = $true; $diffs = @()
        if($expected.clientSize -ne $size){ $ok=$false; $diffs += ("size " + $expected.clientSize + " -> " + $size) }
        foreach($prop in $expected.regions.PSObject.Properties){
          $rn=$prop.Name; $ev=$prop.Value; $cv=$cur[$rn]
          if(-not $cv){ $ok=$false; $diffs += ($rn + ":missing") }
          elseif($cv.sha256 -ne $ev.sha256){ $ok=$false; $diffs += ($rn + ":sha256 " + $ev.sha256.Substring(0,12) + " -> " + $cv.sha256.Substring(0,12)) }
        }
        if($ok){ Write-Output ("PASS " + $case.id + " " + $size + " regions=" + $cur.Count) }
        else { Write-Output ("FAIL " + $case.id + " :: " + ($diffs -join "; ")); $failed++ }
      }
    }
    if(-not $p.HasExited){ Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 250
  }
} finally {
  Remove-Item Env:OMNI_STUDIO_START_VIEW -ErrorAction SilentlyContinue
  if($origCfg){ [IO.File]::WriteAllText($cfgPath,$origCfg,$utf8) } elseif(Test-Path $cfgPath){ Remove-Item $cfgPath -Force }
}
if($UpdateBaseline){
  $manifest = [ordered]@{ schema="omni-ui-visual-baseline/v1"; generatedAt=(Get-Date).ToString("yyyy-MM-ddTHH:mm:ssZ"); viewport=$QAViewport; language=$Lang; description="Pixel-digest baseline for the stable chrome regions (top bar, left navigation, page header, status bar) of key workstation pages. Captured from a local tested session; screenshots are not committed."; gatingRegions=@("topbar","nav","header","statusbar"); cases=$results }
  [IO.File]::WriteAllText($BaselinePath, ($manifest | ConvertTo-Json -Depth 12), $utf8)
  Write-Output ("UPDATED " + $BaselinePath + " cases=" + $results.Count)
  exit 0
}
if($failed -gt 0){ Write-Output ("VISUAL_REGRESSION_FAILED cases=" + $failed); exit 1 }
Write-Output ("VISUAL_REGRESSION_PASS cases=" + $cases.Count)
exit 0