# Classify only windows owned by the launched game. Never export titles, text or frames.
param([Parameter(Mandatory)] [System.Diagnostics.Process]$GameProcess)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System;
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
  public static int clientWidth,clientHeight,colors,changed;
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
  static uint[] previous;
  public static void Measure(int pid){
    int id;GetWindowThreadProcessId(client,out id);if(id!=pid||client==IntPtr.Zero)return;
    var dc=GetDC(client);if(dc==IntPtr.Zero)return;
    try {
      var palette=new System.Collections.Generic.HashSet<uint>();var sample=new uint[32*24];int delta=0;
      for(int i=0;i<sample.Length;i++){
        uint color=GetPixel(dc,(2*(i%32)+1)*clientWidth/64,(2*(i/32)+1)*clientHeight/48);
        sample[i]=color;if(color==0xffffffff)continue;
        palette.Add(color);if(previous!=null && previous[i]!=color)delta++;
      }
      colors=Math.Max(colors,palette.Count);changed=Math.Max(changed,delta);previous=sample;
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
if ($selected -and [GameScreen]::Active($GameProcess.Id) -and [GameScreen]::dialogs -eq 0) {
  if ([GameScreen]::Scene() -eq 'unknown') {
    [GameScreen]::Tap($GameProcess.Id,27,1)
    Start-Sleep -Seconds 10
    [GameScreen]::Measure($GameProcess.Id)
    $events+=[GameScreen]::Scene()
  }
  if ([GameScreen]::Scene() -eq 'login_candidate') {
    [GameScreen]::Tap($GameProcess.Id,81,16)
    [GameScreen]::Tap($GameProcess.Id,65,30)
    [GameScreen]::Tap($GameProcess.Id,13,28)
    Start-Sleep -Seconds 6
    [GameScreen]::Measure($GameProcess.Id)
    $events+=[GameScreen]::Scene()
  }
}
$GameProcess.Refresh()
if ($GameProcess.HasExited) {throw 'process ended'}
@{desktop_height=[GameScreen]::GetSystemMetrics(1);visual_candidates=$events;client_width=[GameScreen]::clientWidth;client_height=[GameScreen]::clientHeight;sample_colors=[GameScreen]::colors;changed_samples=[GameScreen]::changed;hardware_selected=$selected;width=[GameScreen]::width;height=[GameScreen]::height;children=[GameScreen]::children;labels=[GameScreen]::labels;edits=[GameScreen]::editCount;windows=[GameScreen]::windows;dialogs=[GameScreen]::dialogs;game_sized_clients=[GameScreen]::surfaces;dialog_category=[GameScreen]::cause}
