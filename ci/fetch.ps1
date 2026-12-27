# Download one file with a bounded retry: HTTP 408/429/5xx inside the request, and
# every other failure (reset connection, DNS, absent file) by a fresh attempt.
# A partial file is removed before each attempt and on failure. The one published
# line names the attempt count, the exception type and an HTTP status if there was
# one; never a message, a body or a URL.
param(
  [Parameter(Mandatory)] [string]$Url,
  [Parameter(Mandatory)] [string]$Out,
  [int]$Attempts = 3,
  [int]$HttpRetries = 2,
  [int]$RetrySeconds = 5
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($Attempts -lt 1 -or $HttpRetries -lt 0 -or $RetrySeconds -lt 0) { throw 'bad retry budget' }
foreach ($attempt in 1..$Attempts) {
  Remove-Item $Out -Force -ErrorAction SilentlyContinue
  $failure = $null
  try {
    Invoke-WebRequest -Uri $Url -OutFile $Out -MaximumRetryCount $HttpRetries -RetryIntervalSec $RetrySeconds | Out-Null
    if (-not (Test-Path $Out)) { throw 'downloaded file absent' }
  } catch {
    $failure = $_.Exception.GetType().Name
    if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response.StatusCode) {
      $failure += ':' + [int]$_.Exception.Response.StatusCode
    }
  }
  if ($null -eq $failure) {
    Write-Output ('Fetch ok attempts=' + $attempt)
    return
  }
  if ($attempt -eq $Attempts) {
    Write-Output ('Fetch failed attempts=' + $attempt + ' type=' + $failure)
    throw ('download failed after ' + $attempt + ' attempts (' + $failure + ')')
  }
  Start-Sleep -Seconds $RetrySeconds
}
