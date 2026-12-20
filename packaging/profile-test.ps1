# Only for the disposable runner in windows-profile.yml and verify.yml.
$ErrorActionPreference = 'Stop'
$step = 10
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated' }
    $name = 'Review' + [char]0x03A9
    $step = 11
    $profileRoot = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\ProfileList\$($identity.User.Value)").ProfileImagePath
    if ($profileRoot -ne "C:\Users\$name") { throw 'Wrong SID profile' }
    $env:USERPROFILE = $profileRoot
    $env:LOCALAPPDATA = "$profileRoot\AppData\Local"
    $env:APPDATA = "$profileRoot\AppData\Roaming"
    $step = 12
    $local = [Environment]::GetFolderPath('LocalApplicationData', 'Create')
    if (!$local) { throw 'Profile not initialized' }
    $step = 14
    if ($local -ne "C:\Users\$name\AppData\Local") { throw 'Unexpected profile' }
    $step = 13
    $product = 'Siftwarden'
    $version = '1.0.0.4'
    if ($args -contains '-LegacyBeta3') {
        $product = 'CyberSentinel'
        $version = '1.0.0.3'
    }
    $root = Join-Path $local "Programs\$product"
    if (Test-Path -LiteralPath $root) { throw 'Not fresh' }
    $step = 20
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    $env:TEMP = $env:TMP = (New-Item -ItemType Directory -Path "$local\ReviewTemp").FullName
    $env:QT_QPA_PLATFORM = 'windows'
    Set-Culture -CultureInfo de-DE
    [Threading.Thread]::CurrentThread.CurrentCulture = 'de-DE'
    function Invoke-Review([string]$Program, [string]$Options) {
        $process = Start-Process -FilePath $Program -ArgumentList $Options -Wait -PassThru
        if ($process.ExitCode) { throw 'Process failed' }
    }
    $step = 30
    Invoke-Review 'C:\SentinelReview\Setup.exe' '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
    $step = 40
    $exe = "$root\$product.exe"
    if ((Get-Item $exe).VersionInfo.FileVersion -ne $version) { throw 'Wrong version' }
    $shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) "$product.lnk"
    if (!(Test-Path $shortcut)) { throw 'Missing shortcut' }
    $step = 50
    foreach ($scale in '1.25','2') {
        $env:QT_SCALE_FACTOR = $scale
        Invoke-Review $exe '--smoke'
        $step += 1
    }
    $step = 60
    Invoke-Review "$root\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
    if ((Test-Path $exe) -or (Test-Path $shortcut)) { throw 'Uninstall incomplete' }
} catch {
    exit $step
}
exit 0
