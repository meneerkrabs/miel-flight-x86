"""Pick-up analysis of the native probe, exercised on synthetic frames with PowerShell."""

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

CI = Path(__file__).resolve().parent
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")

SCENE = r"""
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition (Get-Content -Raw (Join-Path $env:CI_DIR 'pickup.cs'))
$w=640; $h=480
function Frame { $f=[int[]]::new($w*$h); for($i=0;$i -lt $f.Length;$i++){$f[$i]=0x405060}; return ,$f }
function Part($f,$x,$y,$seed) {
  for($j=0;$j -lt 30;$j++){ for($i=0;$i -lt 40;$i++){
    $f[($y+$j)*$w+$x+$i]=0xC00000 + ((($i*7+$j*13+$seed) % 200) -shl 8) } }
}
$idle=Frame
$ambient=[PickupAnalysis]::Ambient($idle,$idle,$w,$h)
"""


@unittest.skipUnless(PWSH, "PowerShell is not available")
class Analysis(unittest.TestCase):
    def run_ps(self, body):
        done = subprocess.run(
            [PWSH, "-NoProfile", "-NonInteractive", "-Command", SCENE + body],
            env=dict(os.environ, CI_DIR=str(CI)), capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip().splitlines()[-1]

    JUDGE = """
$r=[PickupAnalysis]::Judge($before,$after,$ambient,$w,$h,200,400,320,400)
'{0} {1} {2}' -f $r.verdict,$r.dx,$r.dy
"""

    def test_same_part_at_destination_is_verified(self):
        out = self.run_ps("$before=Frame; Part $before 180 385 1; $after=Frame; Part $after 300 385 1" + self.JUDGE)
        self.assertEqual(out, "MOVED_SAME_OBJECT 120 0")

    def test_another_part_at_destination_is_not_identity(self):
        out = self.run_ps("""
$before=Frame; Part $before 180 385 1
$after=Frame; for($j=0;$j -lt 30;$j++){for($i=0;$i -lt 40;$i++){$after[(385+$j)*$w+300+$i]=0x00FF00}}
""" + self.JUDGE)
        self.assertEqual(out.split()[0], "CHANGED_UNVERIFIED")

    def test_disappearance_alone_is_not_a_move(self):
        out = self.run_ps("$before=Frame; Part $before 180 385 1; $after=Frame" + self.JUDGE)
        self.assertEqual(out.split()[0], "CHANGED_UNVERIFIED")

    def test_untouched_scene_is_no_change(self):
        out = self.run_ps("$before=Frame; Part $before 180 385 1; $after=Frame; Part $after 180 385 1" + self.JUDGE)
        self.assertEqual(out.split()[0], "NO_CHANGE")

    def test_animation_is_ignored(self):
        out = self.run_ps("""
$a=Frame; Part $a 180 385 3; $b=Frame; Part $b 182 385 90
$ambient=[PickupAnalysis]::Ambient($a,$b,$w,$h)
$before=$a; $after=$b
""" + self.JUDGE)
        self.assertEqual(out.split()[0], "NO_CHANGE")

    def test_new_view_is_reported_as_such(self):
        out = self.run_ps("$before=Frame; $after=[int[]]::new($w*$h)" + self.JUDGE)
        self.assertEqual(out.split()[0], "VIEW_CHANGED")

    def test_blobs_carry_only_coordinates_and_counts(self):
        out = self.run_ps("""
$before=Frame; $after=Frame; Part $after 100 100 1
$b=[PickupAnalysis]::Blobs($before,$after,$ambient,$w,$h,50)
'{0} {1} {2} {3} {4} {5}' -f $b.Count,$b[0].x,$b[0].y,$b[0].w,$b[0].h,$b[0].n
""")
        self.assertEqual(out, "1 100 100 40 30 1200")


class Hook(unittest.TestCase):
    def test_window_ps1_runs_the_probe_only_when_selected(self):
        text = (CI / "window.ps1").read_text()
        self.assertIn("if ($env:MIEL_PROBE -eq 'pickup')", text)
        self.assertIn("'pickup.ps1') -GameProcess $GameProcess", text)
        self.assertIn("pickup_skipped_login", text)
        # Shared recordings stay the default and never run together with the probe.
        self.assertIn("$recordings=@('hangar_tour','montage')", text)
        self.assertIn("foreach ($name in $recordings)", text)
        self.assertIn("pickup=$pickup", text)


# Win32 and frame capture do not exist here, so the dry run replaces them: the
# input layer records, the judge follows a scripted queue. Everything else in
# ci/pickup.ps1 runs unchanged, so a control-flow error never costs a Windows run.
FAKE = r"""
using System; using System.Collections.Generic;
public static class GameScreen {
  public static IntPtr client = IntPtr.Zero; public static int clientWidth=640, clientHeight=480;
  public static List<string> log = new List<string>();
  public static void RelMove(int pid,int x,int y){ log.Add("move "+x+","+y); }
  public static void Pulse(int dx,int dy){ }
  public static void mouse_event(uint f,uint dx,uint dy,uint d,UIntPtr e){ log.Add(f==2?"down":"up"); }
  public static int Click(int pid,int x,int y){ log.Add("click "+x+","+y); return 0; }
  public static void Measure(int pid){ }
  public static string Scene(){ return "barn_candidate"; }
}
public static class PickupAnalysis {
  public static string[] queue = {"NO_CHANGE","NO_CHANGE","MOVED_SAME_OBJECT","MOVED_SAME_OBJECT","NO_CHANGE",
    "CHANGED_UNVERIFIED","MOVED_SAME_OBJECT","NO_CHANGE","MOVED_SAME_OBJECT","NO_CHANGE","MOVED_SAME_OBJECT"};
  public static int calls = 0;
  public class Blob { public int x,y,w,h,n; }
  public class Result { public string verdict; public int dx,dy,score,changed; public int[] box; }
  public static int[] Capture(IntPtr w,int width,int height){ return new int[width*height]; }
  public static bool[] Ambient(int[] a,int[] b,int w,int h){ return new bool[w*h]; }
  public static bool[] Union(bool[] a,bool[] b){ return a; }
  public static Blob[] Blobs(int[] b,int[] a,bool[] m,int w,int h,int min){ return new Blob[0]; }
  public static Result Judge(int[] b,int[] a,bool[] m,int w,int h,int fx,int fy,int tx,int ty){
    var r = new Result{verdict=queue[calls < queue.Length ? calls : queue.Length-1], box=new int[0]};
    calls++;
    if (r.verdict=="MOVED_SAME_OBJECT"){ r.dx=110; r.dy=0; r.score=90; r.changed=500; r.box=new int[]{fx-20,fy-10,40,30,1200}; }
    return r;
  }
}
"""

DRY_RUN = r"""
$ErrorActionPreference='Stop'
$src=Get-Content -Raw (Join-Path $env:CI_DIR 'pickup.ps1')
$param="param([Parameter(Mandatory)] [System.Diagnostics.Process]`$GameProcess)"
if (-not $src.Contains($param)) { throw 'param line not found' }
$src=$src.Replace($param, "`$GameProcess=`$fake")
$add="Add-Type -TypeDefinition (Get-Content -Raw (Join-Path `$PSScriptRoot 'pickup.cs'))"
if (-not $src.Contains($add)) { throw 'Add-Type line not found' }
$src=$src.Replace($add, "Add-Type -TypeDefinition @'`n" + $env:FAKE + "`n'@")
$fake=[pscustomobject]@{Id=1}
$fake | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) return $false }
$out=@(& ([scriptblock]::Create($src)))
@{count=$out.Count; result=$out[0]; log=@([GameScreen]::log); judge_calls=[PickupAnalysis]::calls} | ConvertTo-Json -Depth 8 -Compress
"""


@unittest.skipUnless(PWSH, "PowerShell is not available")
class DryRun(unittest.TestCase):
    def test_probe_control_flow_runs_end_to_end_without_pollution(self):
        done = subprocess.run(
            [PWSH, "-NoProfile", "-NonInteractive", "-Command", DRY_RUN],
            env=dict(os.environ, CI_DIR=str(CI), FAKE=FAKE.strip()),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        out = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual(out["count"], 1, out["log"])
        result = out["result"]
        self.assertEqual((result["view"], result["identified"], result["stopped_on_view_change"]), ("barn_candidate", True, False))
        trials = result["trials"]
        self.assertEqual([t["trial"] for t in trials][:3], ["discover"] * 3)
        self.assertEqual([t["verdict"] for t in trials][:3], ["NO_CHANGE", "NO_CHANGE", "MOVED_SAME_OBJECT"])
        # Every later trial grabs the object where it was last seen: (179,390) moved 110 px.
        self.assertEqual([t["from"] for t in trials][3:], [[289, 390], [399, 390], [399, 390], [399, 390], [509, 390], [509, 390], [619, 390], [619, 390]])
        self.assertEqual([t["verdict"] for t in trials][3:], ["MOVED_SAME_OBJECT", "NO_CHANGE", "CHANGED_UNVERIFIED", "MOVED_SAME_OBJECT", "NO_CHANGE", "MOVED_SAME_OBJECT", "NO_CHANGE", "MOVED_SAME_OBJECT"])
        self.assertEqual(out["judge_calls"], len(trials))
        # Ordinary input only: the door click, then one press and release per drag, two plain clicks.
        self.assertEqual(out["log"].count("down"), out["log"].count("up"))
        self.assertEqual(out["log"].count("down"), 9)
        self.assertEqual([l for l in out["log"] if l.startswith("click")], ["click 400,240", "click 619,390", "click 509,400"])


@unittest.skipUnless(PWSH, "PowerShell is not available")
class Scripts(unittest.TestCase):
    def test_scripts_parse_and_embedded_types_compile(self):
        body = r"""
$ErrorActionPreference='Stop'
foreach($name in 'window.ps1','pickup.ps1','fetch.ps1'){
  $path=Join-Path $env:CI_DIR $name; $errors=$null
  [void][System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$errors)
  if($errors){ throw ($name+': '+$errors[0].Message) }
  $m=[regex]::Match((Get-Content -Raw $path),"(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@")
  if($m.Success){ Add-Type -TypeDefinition $m.Groups[1].Value }
}
'ok'
"""
        done = subprocess.run(
            [PWSH, "-NoProfile", "-NonInteractive", "-Command", body],
            env=dict(os.environ, CI_DIR=str(CI)), capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(done.stdout.strip(), "ok", done.stderr)


if __name__ == "__main__":
    unittest.main()
