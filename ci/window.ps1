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
      } else if(r.r>=640 && r.b>=480) surfaces++;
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
@{hardware_selected=$selected;width=[GameScreen]::width;height=[GameScreen]::height;children=[GameScreen]::children;labels=[GameScreen]::labels;edits=[GameScreen]::editCount;windows=[GameScreen]::windows;dialogs=[GameScreen]::dialogs;game_sized_clients=[GameScreen]::surfaces;dialog_category=[GameScreen]::cause}
