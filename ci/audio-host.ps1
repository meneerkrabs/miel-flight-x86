# Host-only CI audio dependency. No driver is bundled or distributed with the game.
param([Parameter(Mandatory)][string]$PrivateDir)
$ErrorActionPreference='Stop'
$dir=Join-Path $PrivateDir 'audio-host'
New-Item -Type Directory $dir | Out-Null
function DownloadChecked($Url,$Name,$Expected) {
  $path=Join-Path $dir $Name
  Invoke-WebRequest -Uri $Url -OutFile $path -TimeoutSec 100
  if ((Get-FileHash $path).Hash.ToLowerInvariant() -ne $Expected) {throw 'host dependency changed'}
  return $path
}
# Official Microsoft Windows Driver Kit. Extract only the signed x64 utility.
$wdk=DownloadChecked 'https://api.nuget.org/v3-flatcontainer/microsoft.windows.wdk.x64/10.0.26100.6584/microsoft.windows.wdk.x64.10.0.26100.6584.nupkg' 'wdk.zip' 'c393d03dfb640b5c92f546b32f6770ef68cd3aaf691956e7d66d8e2c28a1b55e'
$archive=[System.IO.Compression.ZipFile]::OpenRead($wdk)
$tool=Join-Path $dir 'devcon.exe'
try {
  $entry=$archive.Entries | Where-Object { $_.FullName -like '*/x64/devcon.exe' } | Select-Object -First 1
  [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$tool)
} finally {$archive.Dispose()}
if ((Get-FileHash $tool).Hash.ToLowerInvariant() -ne '282ff232c35fcb82dad2fdae56c775523409494b175a5a83d7441b5fa65cb3f9' -or (Get-AuthenticodeSignature $tool).Status -ne 'Valid') {throw 'WDK tool identity'}
# Standalone donationware from VB-Audio, only on the disposable Windows VM.
$zip=DownloadChecked 'https://download.vb-audio.com/Download_CABLE/VBCABLE_Driver_Pack45.zip' 'vb.zip' 'b950e39f01af1d04ea623c8f6d8eb9b6ea5c477c637295fabf20631c85116bfb'
Expand-Archive $zip -DestinationPath (Join-Path $dir 'driver')
$cat=Join-Path $dir 'driver/vbaudio_cable64_win10.cat'
if ((Get-AuthenticodeSignature $cat).Status -ne 'Valid') {throw 'catalog signature'}
$inf=Join-Path $dir 'driver/vbMmeCable64_win10.inf'
& $tool install $inf 'VBAudioVACWDM' *> (Join-Path $dir 'device.log')
Write-Output ('Host device installer exit: '+$LASTEXITCODE)
Start-Sleep -Seconds 5
