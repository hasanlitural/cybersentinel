# Disposable CI only. The standard account install test uses the complete kit.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$root = New-Item -ItemType Directory "$env:RUNNER_TEMP\fixture"
Copy-Item LICENSE, sentinel\icon.ico, packaging\offline.iss, packaging\offline.txt, packaging\destination.iss, packaging\windows-py314.*, packaging\notices\*-3 $root.FullName
New-Item -ItemType Directory "$root\stage"
'test only' | Set-Content "$root\stage\marker.txt"
& 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe' /Q "$root\offline.iss"
if ($LASTEXITCODE) { throw 'Wizard compilation failed' }
$folder = "$root\Selected folder"
Start-Process "$root\ready\Siftwarden-Setup.exe" -ArgumentList '/SP- /NORESTART'
$desktop = [Windows.Automation.AutomationElement]::RootElement
$any = [Windows.Automation.Condition]::TrueCondition
$children = [Windows.Automation.TreeScope]::Children
$descendants = [Windows.Automation.TreeScope]::Descendants
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class FixtureButton {
    [DllImport("user32.dll")]
    public static extern IntPtr SendMessage(IntPtr handle, uint message, IntPtr w, IntPtr l);
    [DllImport("user32.dll", EntryPoint="SendMessageW", CharSet=CharSet.Unicode)]
    public static extern IntPtr SetText(IntPtr handle, uint message, IntPtr w, string value);
}
'@
function Invoke-WizardButton($button) {
    if (!$button.Current.NativeWindowHandle) { throw 'Missing button handle' }
    # Delphi radio buttons do not implement UIA SelectionItem.
    [FixtureButton]::SendMessage($button.Current.NativeWindowHandle,0xF5,[IntPtr]::Zero,[IntPtr]::Zero) | Out-Null
}
$selected = $false
for ($i=0; $i -lt 30; $i++) {
    Start-Sleep 1
    $wizard = $desktop.FindAll($children,$any) | Where-Object {
        $_.Current.ClassName -eq 'TWizardForm' -and $_.Current.Name -like '*Siftwarden*'
    } | Select-Object -First 1
    if (!$wizard) { continue }
    $controls = $wizard.FindAll($descendants,$any) | Where-Object {
        !$_.Current.IsOffscreen -and $_.Current.ClassName -match 'Button|Edit'
    }
    if ($i -lt 8) { $controls | ForEach-Object { "$($_.Current.ClassName) $($_.Current.Name)" } }
    $accept = $controls | Where-Object { $_.Current.Name -like 'I accept*' } | Select-Object -First 1
    if ($accept) {
        Invoke-WizardButton $accept
    }
    $browse = $controls | Where-Object { $_.Current.Name -like 'Browse*' }
    if ($browse) {
        $edit = $controls | Where-Object { $_.Current.ClassName -like '*Edit' } | Select-Object -First 1
        if (!$edit.Current.Name.EndsWith('\Programs\Siftwarden-Offline')) { throw 'Wrong initial folder' }
        $result = [FixtureButton]::SetText($edit.Current.NativeWindowHandle,0xC,[IntPtr]::Zero,$folder)
        if (!$result.ToInt64() -or $edit.Current.Name -ne $folder) { throw 'Folder change failed' }
        $selected = $true
    }
    $install = $controls | Where-Object { $_.Current.Name -eq 'Install' }
    if ($install) {
        if (!$selected) { throw 'Destination page skipped' }
        Invoke-WizardButton $install
        for ($wait=0; $wait -lt 20; $wait++) {
            Start-Sleep 1
            if (Test-Path "$folder\marker.txt") {
                Write-Output 'Visible destination page, Browse and selected folder verified'
                exit 0
            }
        }
        throw 'Selected folder did not receive fixture'
    }
    $next = $controls | Where-Object { $_.Current.Name -like 'Next*' }
    if ($next -and $next.Current.IsEnabled) { Invoke-WizardButton $next }
}
throw 'Wizard did not reach the destination check'
