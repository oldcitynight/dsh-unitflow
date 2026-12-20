# SPDX-License-Identifier: GPL-3.0-only
# Run in the trusted parent under inbox Windows PowerShell. No user arguments
# are evaluated as PowerShell source. The Win32 child inherits only stdio.
param(
  [Parameter(Mandatory=$false)][string]$PayloadFile,
  [Parameter(Mandatory=$false)][string]$Request
)
$ErrorActionPreference = 'Stop'
try {
  if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw ('Windows PowerShell blocked by policy or ConstrainedLanguageMode (' + $ExecutionContext.SessionState.LanguageMode + '; check MachinePolicy/UserPolicy GPO)')
  }
  if ($PayloadFile) {
    try {
      if ([IO.File]::GetAttributes($PayloadFile) -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid launcher payload file' }
      $config = [IO.File]::ReadAllText($PayloadFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
    } finally {
      if ([IO.File]::Exists($PayloadFile)) { [IO.File]::Delete($PayloadFile) }
    }
  } elseif ($Request) {
    $config = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Request)) | ConvertFrom-Json
  } else {
    throw 'Expected -PayloadFile or -Request launcher payload'
  }
  $source = Join-Path $PSScriptRoot 'WindowsLauncher.cs'
  $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash
  # Cache trusted code in private state, outside every workload grant.
  $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  $cache = Join-Path $config.policy.stateDirectory ('.unitflow-launcher-cache-' + $userSid)
  [IO.Directory]::CreateDirectory($cache) | Out-Null
  if ([IO.File]::GetAttributes($cache) -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid launcher cache directory' }
  $dll = Join-Path $cache ($hash + '.dll')
  if (![IO.File]::Exists($dll)) {
    $pending = Join-Path $cache ([Guid]::NewGuid().ToString() + '.dll')
    try {
      $csc = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
      & $csc /nologo /target:library "/out:$pending" $source | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'WindowsLauncher compilation failed' }
      try { [IO.File]::Move($pending, $dll) }
      catch [IO.IOException] { if (![IO.File]::Exists($dll)) { throw } }
    } finally { [IO.File]::Delete($pending) }
  }
  [Reflection.Assembly]::LoadFrom($dll) | Out-Null
  exit [UnitFlow.WindowsLauncher]::Run(
    [string]$config.policy.tier, [string]$config.policy.workspace, [bool]$config.policy.readOnly,
    [string[]]$config.policy.privateRoots, [string]$config.program, [string]$config.commandLine,
    [string]$config.cwd, [string]$config.policy.stateDirectory, [string[]]$config.policy.readPaths)
} catch {
  [Console]::Error.WriteLine("unitflow sandbox: " + $_.Exception.Message)
  exit 125
}
