# Classify only windows owned by the launched game. Never export titles, text or frames.
param([Parameter(Mandatory)] [System.Diagnostics.Process]$GameProcess)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class GameScreen {
  public delegate bool Visit(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumWindows(Visit v, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr h,Visit v,IntPtr p);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern int GetWindowThreadProcessId(IntPtr h,out int id);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h,StringBuilder b,int n);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h,out Rect r);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr h,uint m,IntPtr n,StringBuilder b,uint flags,uint timeout,out IntPtr result);
  public struct Rect {public int l,t,r,b;}
  [DllImport("user32.dll")] public static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr h,IntPtr dc);
  [DllImport("gdi32.dll")] public static extern uint GetPixel(IntPtr dc,int x,int y);
  public static int clientWidth,clientHeight,colors,changed,delta;
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int id);
  public static IntPtr client;
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr insert,int x,int y,int w,int height,uint flags);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out Rect r);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan,uint flags,UIntPtr extra);
  public static bool Active(int pid){int id;GetWindowThreadProcessId(client,out id);return id==pid&&client!=IntPtr.Zero&&client==GetForegroundWindow();}
  [DllImport("user32.dll",EntryPoint="GetWindowLongW")] static extern int Style(IntPtr h,int index);
  [DllImport("user32.dll",EntryPoint="SetWindowLongW")] static extern int Style(IntPtr h,int index,int style);
  public static void Size(int pid){
    if(!Active(pid)||clientWidth!=640||clientHeight<430||clientHeight>=480)return;
    if(GetSystemMetrics(1)==480){
      Style(client,-16,Style(client,-16)&~0x00C40000);
      SetWindowPos(client,IntPtr.Zero,0,0,640,480,0x24);
    } else {Rect r;if(GetWindowRect(client,out r))SetWindowPos(client,IntPtr.Zero,0,0,r.r-r.l,r.b-r.t+480-clientHeight,6);}
  }
  public static void Tap(int pid,byte key,byte scan){
    if(!Active(pid))throw new Exception("focus");
    keybd_event(key,scan,0,UIntPtr.Zero);System.Threading.Thread.Sleep(150);keybd_event(key,scan,2,UIntPtr.Zero);
  }
  [DllImport("user32.dll")] public static extern uint MapVirtualKey(uint code,uint type);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags,uint dx,uint dy,uint data,UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y);
  [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h,ref Point p);
  [DllImport("user32.dll")] public static extern bool GetCursorPos(out Point p);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
  public struct Point {public int x,y;}
  // Ordinary keyboard input: one press and release per character, as a player types.
  public static void Type(int pid,string text){
    if(!Active(pid))throw new Exception("focus");
    foreach(char c in text){byte vk=(byte)char.ToUpperInvariant(c);byte scan=(byte)MapVirtualKey(vk,0);
      keybd_event(vk,scan,0,UIntPtr.Zero);System.Threading.Thread.Sleep(150);keybd_event(vk,scan,2,UIntPtr.Zero);System.Threading.Thread.Sleep(150);}
  }
  // Ordinary pointer input in the 640x480 client space shared with the web build.
  // The game re-centres the system cursor every frame and tracks relative motion, as
  // DirectInput-era clients do, so each step starts from the centre and moves relatively.
  public static void Pulse(int dx,int dy){
    SetCursorPos(GetSystemMetrics(0)/2,GetSystemMetrics(1)/2);
    mouse_event(0x0001,(uint)dx,(uint)dy,0,UIntPtr.Zero);
    System.Threading.Thread.Sleep(20);
  }
  public static void RelMove(int pid,int x,int y){
    if(!Active(pid))throw new Exception("focus");
    for(int i=0;i<8;i++)Pulse(-300,-300);
    int tx=x*clientWidth/640,ty=y*clientHeight/480,steps=8,px=0,py=0;
    for(int i=1;i<=steps;i++){int nx=tx*i/steps,ny=ty*i/steps;Pulse(nx-px,ny-py);px=nx;py=ny;}
  }
  public static int Click(int pid,int x,int y){
    RelMove(pid,x,y);System.Threading.Thread.Sleep(300);mouse_event(0x0002,0,0,0,UIntPtr.Zero);System.Threading.Thread.Sleep(120);mouse_event(0x0004,0,0,0,UIntPtr.Zero);return 0;
  }
  public static void Drag(int pid,int x1,int y1,int x2,int y2,int steps){
    RelMove(pid,x1,y1);System.Threading.Thread.Sleep(300);mouse_event(0x0002,0,0,0,UIntPtr.Zero);System.Threading.Thread.Sleep(200);
    int ax=x1*clientWidth/640,ay=y1*clientHeight/480,bx=x2*clientWidth/640,by=y2*clientHeight/480;
    for(int i=1;i<=steps;i++){int nx=ax+(bx-ax)*i/steps,ny=ay+(by-ay)*i/steps;Pulse(nx-ax,ny-ay);ax=nx;ay=ny;}
    System.Threading.Thread.Sleep(200);mouse_event(0x0004,0,0,0,UIntPtr.Zero);
  }
  public static string Scene(){
    if(previous==null)return "unknown";
    int blue=0,green=0,orange=0;
    for(int i=0;i<previous.Length;i++){
      int x=i%32,y=i/32;uint c=previous[i];int r=(int)(c&255),g=(int)((c>>8)&255),b=(int)((c>>16)&255);
      if(b>190&&b>r+25&&g>150)blue++;
      if(x<8&&y>=6&&y<=14&&g>r+12&&g>b+10)green++;
      if(x>=9&&x<27&&y>=7&&y<14&&r>g+22&&r>b+30)orange++;
    }
    return blue>310?"login_candidate":green>24&&orange>30?"barn_candidate":"unknown";
  }
  // Coarse colour classes, kept identical to the web measurement in ci/flight_beta.py.
  public static string Classify(uint c){
    int r=(int)(c&255),g=(int)((c>>8)&255),b=(int)((c>>16)&255);
    int mx=Math.Max(r,Math.Max(g,b)),mn=Math.Min(r,Math.Min(g,b));
    if(c==0xffffffff)return "invalid";
    if(mx<48)return "black";
    if(mn>220)return "white";
    if(mx-mn<28)return "grey";
    if(b>=r&&b>=g)return "blue";
    if(g>=r&&g>=b)return "green";
    if(100*g>=72*r&&100*b<=60*g)return "yellow";
    if(r>150&&45*r<=100*g&&100*g<=85*r&&100*b<=55*g)return "orange";
    if(r<170&&100*g<=72*r&&100*b<=75*g&&r-g>25)return "brown";
    return "red";
  }
  static uint[] previous;
  // Local change measurement (same box, sample count and tolerance as ci/flight_replay.py).
  // Samples stay in memory; only the number of changed samples leaves this host.
  static uint[][] regionStart;
  static uint[][] Regions(int[] xy){
    var dc=GetDC(client);var all=new uint[xy.Length/2][];
    try{ for(int n=0;n<all.Length;n++){all[n]=new uint[256];
      for(int j=0;j<16;j++)for(int i=0;i<16;i++){
        int x=xy[2*n]-32+(2*i+1)*2,y=xy[2*n+1]-32+(2*j+1)*2;
        all[n][j*16+i]=GetPixel(dc,x*clientWidth/640,y*clientHeight/480);}}
    } finally {ReleaseDC(client,dc);}
    return all;
  }
  public static void RegionStart(int[] xy){regionStart=Regions(xy);}
  public static int[] RegionChanges(int[] xy){
    var now=Regions(xy);var result=new int[now.Length];
    for(int n=0;n<now.Length;n++)for(int s=0;s<256;s++){
      uint a=regionStart[n][s],b=now[n][s];
      int dr=Math.Abs((int)(a&255)-(int)(b&255)),dg=Math.Abs((int)((a>>8)&255)-(int)((b>>8)&255)),db=Math.Abs((int)((a>>16)&255)-(int)((b>>16)&255));
      if(Math.Max(dr,Math.Max(dg,db))>32)result[n]++;
    }
    return result;
  }
  public static Dictionary<string,int> counts=new Dictionary<string,int>();
  public static void Measure(int pid){
    int id;GetWindowThreadProcessId(client,out id);if(id!=pid||client==IntPtr.Zero)return;
    var dc=GetDC(client);if(dc==IntPtr.Zero)return;
    try {
      var palette=new System.Collections.Generic.HashSet<uint>();var sample=new uint[32*24];int d=0;
      var tally=new Dictionary<string,int>();
      for(int i=0;i<sample.Length;i++){
        uint color=GetPixel(dc,(2*(i%32)+1)*clientWidth/64,(2*(i/32)+1)*clientHeight/48);
        sample[i]=color;string k=Classify(color);int n;tally.TryGetValue(k,out n);tally[k]=n+1;
        if(color==0xffffffff)continue;
        palette.Add(color);if(previous!=null && previous[i]!=color)d++;
      }
      counts=tally;delta=d;colors=Math.Max(colors,palette.Count);changed=Math.Max(changed,d);previous=sample;
    } finally {ReleaseDC(client,dc);}
  }
  public static int dialogs, surfaces, windows;
  public static string cause="NONE";
  public static int width,height,children,labels,editCount; public static IntPtr hardware;
  [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
  public static bool Select(){IntPtr result;return SendMessageTimeout(hardware,245,IntPtr.Zero,null,2,2500,out result)!=IntPtr.Zero;}
  public static void Scan(int pid) {
    windows=dialogs=surfaces=0;cause="NONE";hardware=IntPtr.Zero;
    EnumWindows((h,p)=>{int id;GetWindowThreadProcessId(h,out id);if(id!=pid||!IsWindowVisible(h))return true;
      windows++;var cls=new StringBuilder(128);GetClassName(h,cls,128);Rect r;GetClientRect(h,out r);
      if(cls.ToString()=="#32770"){
        dialogs++;cause="UNKNOWN_DIALOG";int n=0,edits=0,hw=0,sw=0;IntPtr choice=IntPtr.Zero;
        EnumChildWindows(h,(c,q)=>{int owner;GetWindowThreadProcessId(c,out owner);if(owner!=pid)return true;
          var b=new StringBuilder(512);IntPtr result;SendMessageTimeout(c,13,(IntPtr)512,b,2,300,out result);
          var text=b.ToString().ToLowerInvariant();n++;
          var k=new StringBuilder(120);GetClassName(c,k,120);
          if(k.ToString().ToLowerInvariant()=="edit")edits++;
          if(k.ToString().ToLowerInvariant()=="button"&&IsWindowVisible(c)&&IsWindowEnabled(c)){
            if(text=="hardware"){hw++;choice=c;}if(text=="software")sw++;
          }
          if(text.Contains("sound")||text.Contains("audio")||text.Contains("geluid"))cause="AUDIO";
          else if(text.Contains("direct3d")||text.Contains("directdraw")||text.Contains("video"))cause="DISPLAY";
          else if(text.Contains("cd-rom")||text.Contains("disc"))cause="MEDIA";
          return true;},IntPtr.Zero);
        width=r.r;height=r.b;children=n;labels=hw+sw;editCount=edits;
        if(r.r==318 && r.b==140 && n==3 && edits==1 && hw==1 && sw==1){hardware=choice;cause="RENDERER_CHOICE";}
      } else {
        if(r.r>=640 && r.b>=480) surfaces++;
        if(r.r*r.b>clientWidth*clientHeight){client=h;clientWidth=r.r;clientHeight=r.b;}
      }
      return true;},IntPtr.Zero);
  }
}
'@
$GameProcess.Refresh()
if ($GameProcess.HasExited) {throw 'early exit'}
[GameScreen]::Scan($GameProcess.Id)
$selected=$false
if ([GameScreen]::dialogs -eq 1 -and [GameScreen]::cause -eq 'RENDERER_CHOICE') {
  $selected=[GameScreen]::Select()
  $exited=$GameProcess.WaitForExit(15000)
  if ($exited) {return @{dialogs=0;game_sized_clients=0;hardware_selected=$selected;exit_code=$GameProcess.ExitCode}}
  [GameScreen]::Scan($GameProcess.Id)
}
[GameScreen]::Size($GameProcess.Id)
[GameScreen]::Scan($GameProcess.Id)
$events=@()
for ($i=0; $i -lt 4; $i++) {
  [GameScreen]::Measure($GameProcess.Id)
  if ($GameProcess.WaitForExit(650)) {throw 'late exit'}
}
$events+=[GameScreen]::Scene()
# Per-snapshot colour-class counts only: no pixels, text or titles leave this host.
$timeline=New-Object System.Collections.ArrayList
$pointerProbes=New-Object System.Collections.ArrayList
$executed=New-Object System.Collections.ArrayList
$scans=New-Object System.Collections.ArrayList
$loginSubmitted=$false
$pickup=$null
function Snap($label) {
  [GameScreen]::Measure($GameProcess.Id)
  [void]$timeline.Add(@{label=$label;classes=[GameScreen]::counts;delta=[GameScreen]::delta;distinct=[GameScreen]::colors;scene=[GameScreen]::Scene()})
}
function Wait($seconds) {
  if ($GameProcess.WaitForExit([int]($seconds*1000))) {throw 'process ended'}
}
if ($selected -and [GameScreen]::Active($GameProcess.Id) -and [GameScreen]::dialogs -eq 0) {
  if ([GameScreen]::Scene() -eq 'unknown') {
    [GameScreen]::Tap($GameProcess.Id,27,1)
    Wait 10
    [GameScreen]::Measure($GameProcess.Id)
    $events+=[GameScreen]::Scene()
  }
  if ([GameScreen]::Scene() -eq 'login_candidate') {
    Snap 'login'
    [GameScreen]::Type($GameProcess.Id,'QA')
    [GameScreen]::Tap($GameProcess.Id,13,28)
    $loginSubmitted=$true
    $waited=0
    foreach ($t in 1,2,3,4,6,8,10,14,18,22) {
      Wait ($t-$waited)
      $waited=$t
      Snap "t$t"
    }
    $events+=[GameScreen]::Scene()
    # Probe selection (MIEL_PROBE, validated by the workflow): 'pickup' runs the
    # native-only hangar pick-up probe instead of the shared recordings, from the
    # post-login outside view (scene 'unknown'; the login screen is 'login_candidate').
    # It changes the hangar, so the two never run together.
    $recordings=@('hangar_tour','montage')
    if ($env:MIEL_PROBE -eq 'pickup') {
      $recordings=@()
      $scene=[GameScreen]::Scene()
      if ($scene -ne 'login_candidate') {
        $events+='pickup_probe'
        try {
          $out = @(& (Join-Path $PSScriptRoot 'pickup.ps1') -GameProcess $GameProcess)
          if ($out.Count -ne 1) { $events+=('pickup_output_'+$out.Count) }
          $pickup = @($out | Where-Object { $_ -is [hashtable] }) | Select-Object -First 1
        } catch { $m=[string]$_.Exception.Message; if ($m.Length -gt 48) { $m=$m.Substring(0,48) }; $events+=('pickup_stopped_'+$m) }
      } else { $events+='pickup_skipped_login' }
      $events+=[GameScreen]::Scene()
    }
    # Ambient change level: the smallest delta of the last three snapshots, so a view
    # with animation does not mask real reactions and a static view needs only a few.
    function Ambient {
      $m=-1
      foreach ($s in $timeline[-3..-1]) { if ($m -lt 0 -or $s.delta -lt $m) {$m=$s.delta} }
      return $m
    }
    $reaction=(Ambient)+38
    # Shared recordings (ci/replay/*.json): the same ordinary input the web probe performs
    # in the 640x480 client space, executed here with the relative pointer. Every step is
    # followed by a snapshot labelled with the step id and a step of the pointer away, so
    # the report aligns both builds step by step. The login diagnostics above are the
    # recording's native setup; only the shared steps run here.
    $VK=@{Enter=@(0x0D,28);Shift=@(0x10,42);Escape=@(0x1B,1);Space=@(0x20,57);ArrowDown=@(0x28,80);ArrowUp=@(0x26,72);ArrowLeft=@(0x25,75);ArrowRight=@(0x27,77);w=@(0x57,17)}
    try {
    foreach ($name in $recordings) {
      $path=Join-Path $PSScriptRoot ('replay/'+$name+'.json')
      if (-not (Test-Path $path)) { continue }
      $rec=$null
      try { $rec=Get-Content $path -Raw | ConvertFrom-Json } catch { $rec=$null }
      if ($null -eq $rec -or $null -eq $rec.steps) { $events+=('replay_invalid_'+$name); continue }
      [void]$executed.Add($name)
      foreach ($step in @($rec.steps)) {
        if (-not [GameScreen]::Active($GameProcess.Id)) { break }
        [GameScreen]::Scan($GameProcess.Id)
        if ([GameScreen]::dialogs -gt 0) { break }
        $i=$step.input
        $points=$null
        if ($null -ne $step.regions) {
          $points=[int[]]@($step.regions | ForEach-Object { $_[0]; $_[1] })
          [void][GameScreen]::RegionStart($points)
        }
        if ($null -ne $i) {
          switch ([string]$i.type) {
            'wait' { Wait (([double]$i.ms)/1000) }
            'key' { $k=[string]$i.key; if (-not $VK.ContainsKey($k)) { throw ('unknown key '+$k) }; [void][GameScreen]::Tap($GameProcess.Id,[byte]($VK[$k][0]),[byte]($VK[$k][1])) }
            'type' { [void][GameScreen]::Type($GameProcess.Id,[string]$i.text) }
            'click' { [void][GameScreen]::Click($GameProcess.Id,[int]$i.x,[int]$i.y) }
            'move' { [void][GameScreen]::RelMove($GameProcess.Id,[int]$i.x,[int]$i.y) }
            'drag' { [void][GameScreen]::Drag($GameProcess.Id,[int]$i.from[0],[int]$i.from[1],[int]$i.to[0],[int]$i.to[1],[int]$i.steps) }
            default { throw ('unknown input '+[string]$i.type) }
          }
        }
        if ($step.settle_ms) { Wait (([double]$step.settle_ms)/1000) }
        $label=[string]$step.id
        if ($null -ne $points) { [void][GameScreen]::RelMove($GameProcess.Id,320,470); Wait 0.8 }
        Snap $label
        if ($null -ne $points) { $timeline[$timeline.Count-1].regions=@([GameScreen]::RegionChanges($points)) }
        $events+=[GameScreen]::Scene()
        $px=$i.x; $py=$i.y
        if ([string]$i.type -eq 'drag') { $px=$i.from[0]; $py=$i.from[1] }
        [void]$pointerProbes.Add(@{x=$px;y=$py;label=$label;delivery='relative';type=[string]$i.type;delta=$timeline[$timeline.Count-1].delta;reacted=($timeline[$timeline.Count-1].delta -ge $reaction);ambient=($reaction-38)})
        [void][GameScreen]::RelMove($GameProcess.Id,320,470)
        Wait 0.8
        # Alignment clicks bring this build back to the shared view after a known
        # difference; snapshotted so the next step starts from it, never judged.
        if ($null -ne $step.align -and $null -ne $step.align.native) {
          foreach ($fix in @($step.align.native)) {
            [void][GameScreen]::Click($GameProcess.Id,[int]$fix.input.x,[int]$fix.input.y)
            Wait (([double]$fix.settle_ms)/1000)
          }
          [void][GameScreen]::RelMove($GameProcess.Id,320,470)
          Wait 0.8
          Snap ([string]$step.id+'_aligned')
        }
        $reaction=(Ambient)+38
        # Native-only discovery: short drags from grid points, to find where the original
        # has something movable. Only coordinates and changed-sample counts are kept.
        if ($null -ne $step.scan) {
          $hits=New-Object System.Collections.ArrayList; $tried=0; $aborted=$false
          foreach ($y in @($step.scan.y)) {
            foreach ($x in @($step.scan.x)) {
              if ($aborted -or -not [GameScreen]::Active($GameProcess.Id)) { continue }
              $pt=[int[]]@([int]$x,[int]$y)
              [GameScreen]::Measure($GameProcess.Id)
              [GameScreen]::RegionStart($pt)
              [void][GameScreen]::Drag($GameProcess.Id,[int]$x,[int]$y,[int]$x,([int]$y+[int]$step.scan.dy),8)
              [void][GameScreen]::RelMove($GameProcess.Id,320,470)
              Wait 0.9
              $tried++
              $changed=@([GameScreen]::RegionChanges($pt))[0]
              [GameScreen]::Measure($GameProcess.Id)
              if ([GameScreen]::delta -gt 300) { $aborted=$true }
              if ($changed -ge 26) { [void]$hits.Add(@{x=[int]$x;y=[int]$y;changed=$changed;view_changed=$aborted}) }
            }
          }
          [void]$scans.Add(@{step=$label;tried=$tried;aborted=$aborted;hits=@($hits)})
        }
      }
    }
    } catch { $m=[string]$_.Exception.Message; if ($m.Length -gt 48) { $m=$m.Substring(0,48) }; $events+=('replay_stopped_'+$m) }
    $events+=[GameScreen]::Scene()
  }
}
$GameProcess.Refresh()
if ($GameProcess.HasExited) {throw 'process ended'}
@{desktop_height=[GameScreen]::GetSystemMetrics(1);visual_candidates=$events;client_width=[GameScreen]::clientWidth;client_height=[GameScreen]::clientHeight;sample_colors=[GameScreen]::colors;changed_samples=[GameScreen]::changed;hardware_selected=$selected;width=[GameScreen]::width;height=[GameScreen]::height;children=[GameScreen]::children;labels=[GameScreen]::labels;edits=[GameScreen]::editCount;windows=[GameScreen]::windows;dialogs=[GameScreen]::dialogs;game_sized_clients=[GameScreen]::surfaces;dialog_category=[GameScreen]::cause;login_submitted=$loginSubmitted;recordings=@($executed);pickup=$pickup;scans=@($scans);timeline=$timeline;pointer_probes=$pointerProbes}
