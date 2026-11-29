param(
    [Parameter(Mandatory=$true)][string]$Project,
    [string]$Executable,
    [string]$Node, [string]$GuiExecutable
)
$ErrorActionPreference='Stop'
$repo=Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot 'gui-paths.ps1')
$Executable, $gui = Get-GuiBuildPaths $repo $Executable $GuiExecutable
if(!$Node){$Node=(Get-Command node -ErrorAction Stop).Source}
$bridge=Join-Path $repo 'agent/desktop.mjs'
foreach($file in @($Executable,$Node,$gui,$bridge)){if(!(Test-Path -LiteralPath $file -PathType Leaf)){throw "Missing runtime file: $file"}}
$resolvedProject=(Resolve-Path -LiteralPath $Project).Path
# Native PowerShell invocation preserves literal arguments, including spaces.
& $gui --project $resolvedProject --exe (Resolve-Path -LiteralPath $Executable).Path --node $Node --agent $bridge
