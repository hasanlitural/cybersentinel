# Run only on a disposable Windows CI worker. No real user profiles.
param([switch]$Child)
$ErrorActionPreference = 'Stop'
$stage = 'C:\OfflineReview'
if (!$Child) {
    $kit = "$env:RUNNER_TEMP\Private kit"
    New-Item -ItemType Directory $stage | Out-Null
    Copy-Item "$kit\Siftwarden-Setup.exe", $PSCommandPath, benchmarks\installed_inventory.py $stage
    $name = 'Offline' + [char]0x03A9
    $secret = ConvertTo-SecureString ("aB7!" + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $secret
    $rule = 'SiftwardenOffline-' + [guid]::NewGuid()
    try {
        $users = Get-LocalGroup -SID S-1-5-32-545
        if ($account.SID.Value -notin (Get-LocalGroupMember $users).SID.Value) {
            Add-LocalGroupMember -Group $users -Member $account
        }
        if (Get-NetFirewallProfile | Where-Object Enabled -ne True) { throw 'Inactive firewall' }
        $address = [Net.Dns]::GetHostAddresses('github.com') | Where-Object AddressFamily -eq InterNetwork | Select-Object -First 1
        $client = [Net.Sockets.TcpClient]::new()
        $client.Connect($address,443)
        $client.Dispose()
        $address.IPAddressToString | Set-Content "$stage\canary.txt" -Encoding ascii
        New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Outbound -Action Block -Profile Any -LocalUser "D:(A;;CC;;;$($account.SID.Value))" | Out-Null
        $credential = [PSCredential]::new("$env:COMPUTERNAME\$name", $secret)
        $p = Start-Process powershell.exe -Credential $credential -LoadUserProfile -UseNewEnvironment -WorkingDirectory $stage -ArgumentList "-NoProfile -NonInteractive -File $stage\test-offline.ps1 -Child" -PassThru
        if (!$p.WaitForExit(300000)) { Get-Content "C:\Users\$name\review.txt" -ErrorAction Continue; throw "Offline review timed out" }
        $reviewHome = "C:\Users\$name"
        Get-Content "$reviewHome\review.txt" -ErrorAction Continue
        if ($p.ExitCode) { throw "Offline verification failed $($p.ExitCode)" }
        Copy-Item "$reviewHome\online.cdx.json" "$env:RUNNER_TEMP\installed.cdx.json"
    } finally {
        Remove-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue
        Remove-LocalUser -SID $account.SID
    }
    return
}

$name = 'Offline' + [char]0x03A9
$profileRoot = "C:\Users\$name"
$log = "$profileRoot\review.txt"
try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($me.Name -ne "$env:COMPUTERNAME\$name" -or [Security.Principal.WindowsPrincipal]::new($me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Wrong user' }
    $env:USERPROFILE = $profileRoot
    $env:LOCALAPPDATA = "$profileRoot\AppData\Local"
    $env:APPDATA = "$profileRoot\AppData\Roaming"
    $env:TEMP = $env:TMP = (New-Item -ItemType Directory "$profileRoot\TempOffline").FullName
    $env:PATH = "$env:SystemRoot\system32;$env:SystemRoot"
    Set-Location $profileRoot
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect((Get-Content "$stage\canary.txt"),443)
        throw 'Outbound connection unexpectedly succeeded'
    } catch [Net.Sockets.SocketException] {
        if ($_.Exception.SocketErrorCode -ne 'AccessDenied') { throw }
    } finally { $client.Dispose() }
    'Outbound TCP denied for standard user' | Set-Content $log
    $setup = "$stage\Siftwarden-Setup.exe"
    $target = "$profileRoot\Investigation Tools\Personal " + [char]0x00C9
    $flags = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
    $options = "$flags /DIR=""$target"""
    New-Item -ItemType Directory $target | Out-Null
    $guard = Join-Path $target 'existing.txt'
    'preserve' | Set-Content $guard
    $p = Start-Process $setup -ArgumentList "$options /LOG=""$profileRoot\reject.log""" -Wait -PassThru
    if ($p.ExitCode -eq 0) { throw "Nonempty directory accepted" }
    if (!$p.ExitCode -or (Get-Content $guard) -ne 'preserve' -or !(Select-String 'Choose an empty' reject.log)) { throw 'Unsafe directory accepted' }
    Remove-Item -LiteralPath $guard
    'Nonempty directory rejected' | Add-Content $log
    $p = Start-Process $setup -ArgumentList "$options /LOG=""$profileRoot\install.log""" -Wait -PassThru
    if ($p.ExitCode) { Get-Content install.log -Tail 15 | Add-Content $log; throw 'Installation failed' }
    if ((Test-Path "$target\packages\PIL") -or (Test-Path "$target\packages\reportlab")) { throw "Unexpected image runtime" }
    foreach ($notice in "LGPL-3","GPL-3","windows-py314.lock","windows-py314.urls") {
        if (!(Test-Path "$target\notices\$notice")) { throw "Missing notice" }
    }
    $exe = "$target\python.exe"
    $shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'Siftwarden Offline.lnk'
    if (!(Test-Path $shortcut)) { throw 'Missing shortcut' }
    $shell = New-Object -ComObject Shell.Application
    $link = $shell.NameSpace([IO.Path]::GetDirectoryName($shortcut)).ParseName([IO.Path]::GetFileName($shortcut)).GetLink
    if ($link.Path -ne "$target\pythonw.exe" -or $link.Arguments -ne '-I -B -m sentinel.desktop') { throw 'Wrong target' }
    'Custom Unicode directory and shortcut verified' | Add-Content $log
    & $exe -I -B "$stage\installed_inventory.py" *>> $log
    if ($LASTEXITCODE) { throw 'Installed inventory failed' }
    & $exe -I -B -c "import sqlite3; assert sqlite3.sqlite_version=='3.55.0'"
    if ($LASTEXITCODE) { throw 'Wrong SQLite' }
    foreach ($scale in '1.25','2') {
        $env:QT_SCALE_FACTOR = $scale
        $p = Start-Process "$target\pythonw.exe" -ArgumentList '-I -B -m sentinel.desktop --smoke' -Wait -PassThru
        if ($p.ExitCode) { throw 'Desktop smoke failed' }
    }
    'Installed analysis, models and reporting verified' | Add-Content $log
    $app = Start-Process "$target\pythonw.exe" -ArgumentList $link.Arguments -PassThru
    for ($i=0; $i -lt 60; $i++) {
        Start-Sleep 1
        $app.Refresh()
        if ($app.MainWindowTitle -match 'Siftwarden') { break }
    }
    if ($app.MainWindowTitle -notmatch 'Siftwarden' -or !$app.Responding -or !$app.CloseMainWindow() -or !$app.WaitForExit(30000) -or $app.ExitCode) { throw 'Desktop launch failed' }
    $db = "$env:LOCALAPPDATA\Siftwarden\case-Default.sqlite"
    $hash = (Get-FileHash $db).Hash
    $p = Start-Process "$target\unins000.exe" -ArgumentList $flags -Wait -PassThru
    if ($p.ExitCode -or (Test-Path $exe) -or (Test-Path $shortcut) -or (Get-FileHash $db).Hash -ne $hash) { throw 'Removal failed' }
    'Window closed normally. Removal preserved the database.' | Add-Content $log
} catch {
    $_.Exception.Message | Add-Content $log
    $_.InvocationInfo.ScriptLineNumber | Add-Content $log
    exit 1
}
