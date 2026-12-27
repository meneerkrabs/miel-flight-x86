# Hangar pick-up probe: ordinary mouse input only. Finds something the original lets a
# player move, proves it is the same object, then varies gesture and timing on it.
# Publishes verdicts, offsets, boxes and pixel counts; frames never leave memory.
param([Parameter(Mandatory)] [System.Diagnostics.Process]$GameProcess)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition (Get-Content -Raw (Join-Path $PSScriptRoot 'pickup.cs'))
$id=$GameProcess.Id
$trials=New-Object System.Collections.ArrayList
$script:stop=$false

function Pause($ms) { if ($GameProcess.WaitForExit([int]$ms)) { throw 'process ended' } }
function Shot { ,([PickupAnalysis]::Capture([GameScreen]::client,640,480)) }
# Every compared frame has the pointer parked on the same spot.
function Frame { [GameScreen]::RelMove($id,320,470); Pause 900; ,(Shot) }
function Press { [GameScreen]::mouse_event(0x0002,0,0,0,[UIntPtr]::Zero) }
function Release { [GameScreen]::mouse_event(0x0004,0,0,0,[UIntPtr]::Zero) }
function Drag($from,$to,$hold,$steps) {
  [GameScreen]::RelMove($id,$from[0],$from[1]); Pause 300; Press
  if ($hold -gt 0) { Pause $hold }
  $px=$from[0]; $py=$from[1]
  for ($i=1; $i -le $steps; $i++) {
    $nx=$from[0]+[int](($to[0]-$from[0])*$i/$steps); $ny=$from[1]+[int](($to[1]-$from[1])*$i/$steps)
    [GameScreen]::Pulse($nx-$px,$ny-$py); $px=$nx; $py=$ny
  }
  Pause 200; Release
}
function Record($name,$before,$after,$from,$to) {
  $r=[PickupAnalysis]::Judge($before,$after,$script:ambient,640,480,$from[0],$from[1],$to[0],$to[1])
  [void]$trials.Add(@{trial=$name;from=$from;to=$to;verdict=$r.verdict;dx=$r.dx;dy=$r.dy;score=$r.score;changed=$r.changed;box=$r.box})
  if ($r.verdict -eq 'VIEW_CHANGED') { $script:stop=$true }
  return $r
}

[void][GameScreen]::Click($id,400,240); Pause 6000
$a=Frame; Pause 700; $b=Frame; Pause 1300; $c=Frame
$script:ambient=[PickupAnalysis]::Union([PickupAnalysis]::Ambient($a,$b,640,480),[PickupAnalysis]::Ambient($b,$c,640,480))
$ambientCount=@($script:ambient | Where-Object { $_ }).Count
[GameScreen]::Measure($id); $view=[GameScreen]::Scene()

# 1. Discovery: a sideways drag along the floor, judged by object identity. The grid
#    includes the floor points where earlier scans saw something move (179 and 359).
$held=$null
:search foreach ($y in 390,420) {
  foreach ($x in 89,134,179,224,269,314,359,404,449,494,539) {
    if ($script:stop) { break search }
    $from=@($x,$y); $to=@($(if ($x -lt 320) { $x+110 } else { $x-110 }),$y)
    $before=Frame; Drag $from $to 200 8; $after=Frame
    $r=Record 'discover' $before $after $from $to
    if ($r.verdict -eq 'MOVED_SAME_OBJECT') { $held=@(($x+$r.dx),($y+$r.dy)); break search }
  }
}

# 2. Semantics on the object just identified. Each trial grabs it where it was last seen.
if ($held) {
  function Target { @($(if ($held[0] -lt 320) { $held[0]+110 } else { $held[0]-110 }),400) }
  foreach ($t in @(@('drag_again',200,8),@('drag_hold0',0,8),@('drag_hold50',50,8),@('drag_hold800',800,8),@('drag_one_step',200,1),@('drag_slow',200,32))) {
    if ($script:stop) { break }
    $from=$held; $to=Target
    $before=Frame; Drag $from $to $t[1] $t[2]; $after=Frame
    $r=Record $t[0] $before $after $from $to
    if ($r.verdict -eq 'MOVED_SAME_OBJECT') { $held=@(($from[0]+$r.dx),($from[1]+$r.dy)) }
  }
  if (-not $script:stop) {
    # Click without moving, then move: does the object follow a released button?
    $from=$held; $to=Target
    $before=Frame; [void][GameScreen]::Click($id,$from[0],$from[1]); Pause 300
    [GameScreen]::RelMove($id,$to[0],$to[1]); Pause 900; $mid=Shot
    $null=Record 'click_then_move' $before $mid $from $to
    if (-not $script:stop) {
      [void][GameScreen]::Click($id,$to[0],$to[1]); $after=Frame
      $r=Record 'click_then_click' $before $after $from $to
      if ($r.verdict -eq 'MOVED_SAME_OBJECT') { $held=@(($from[0]+$r.dx),($from[1]+$r.dy)) }
    }
  }
}
@{view=$view;ambient_pixels=$ambientCount;identified=[bool]$held;stopped_on_view_change=$script:stop;trials=@($trials)}
