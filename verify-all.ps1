param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$ExtraArgs
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $RepoRoot
try {
  $hasModeFlag = $false
  foreach ($a in $ExtraArgs) {
    if ($a -eq "--cleanroom" -or $a -eq "--skip-cleanroom") {
      $hasModeFlag = $true
      break
    }
  }

  $nodeArgs = @("scripts/verify-cleanroom.mjs")
  if (-not $hasModeFlag) {
    $nodeArgs += "--cleanroom"
  }
  if ($ExtraArgs) {
    $nodeArgs += $ExtraArgs
  }

  & node @nodeArgs
  exit $LASTEXITCODE
} finally {
  Pop-Location
}
