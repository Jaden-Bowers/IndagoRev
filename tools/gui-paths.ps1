function Resolve-GuiBinary($Repo, $Override, [string[]]$Candidates) {
    $paths = if ($Override) { $Override } else {
        foreach ($candidate in $Candidates) { Join-Path $Repo $candidate }
    }
    foreach ($path in $paths) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            return (Resolve-Path -LiteralPath $path).Path
        }
    }
    throw "Missing executable. Checked: $($paths -join ', ')"
}

function Get-GuiBuildPaths($Repo, $CliOverride, $GuiOverride) {
    $Executable=Resolve-GuiBinary $Repo $CliOverride @('out/native-Windows/Release/indago.exe','out/build/Release/indago.exe')
    $gui=Resolve-GuiBinary $Repo $GuiOverride @('out/gui/Release/indago-gui.exe','out/gui-layouts/Release/indago-gui.exe','out/native-Windows/gui/Release/indago-gui.exe')
    Write-Host "GUI: $gui"
    Write-Host "CLI: $Executable"
    return $Executable, $gui
}
