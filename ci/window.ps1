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
  public static void Scan(int pid) {
    EnumWindows((h,p)=>{int id;GetWindowThreadProcessId(h,out id);if(id!=pid||!IsWindowVisible(h))return true;
      windows++;var cls=new StringBuilder(128);GetClassName(h,cls,128);Rect r;GetClientRect(h,out r);
      if(cls.ToString()=="#32770"){
        dialogs++;cause="UNKNOWN_DIALOG";
        EnumChildWindows(h,(c,q)=>{int owner;GetWindowThreadProcessId(c,out owner);if(owner!=pid)return true;
          var b=new StringBuilder(512);IntPtr result;SendMessageTimeout(c,13,(IntPtr)512,b,2,300,out result);
          var text=b.ToString().ToLowerInvariant();
          if(text.Contains("sound")||text.Contains("audio")||text.Contains("geluid"))cause="AUDIO";
          else if(text.Contains("direct3d")||text.Contains("directdraw")||text.Contains("video"))cause="DISPLAY";
          else if(text.Contains("cd-rom")||text.Contains("disc"))cause="MEDIA";
          return true;},IntPtr.Zero);
      } else if(r.r>=640 && r.b>=480) surfaces++;
      return true;},IntPtr.Zero);
  }
}
'@
$GameProcess.Refresh()
if ($GameProcess.HasExited) {throw 'early exit'}
[GameScreen]::Scan($GameProcess.Id)
@{windows=[GameScreen]::windows;dialogs=[GameScreen]::dialogs;game_sized_clients=[GameScreen]::surfaces;dialog_category=[GameScreen]::cause}
