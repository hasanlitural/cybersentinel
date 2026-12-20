param([Parameter(Mandatory)][string]$Bundle)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Bundle).Path
$versions = @{}
Get-ChildItem -LiteralPath "$root\_internal" -Recurse -File |
  Where-Object { $_.Extension -in '.dll', '.pyd', '.exe' } |
  ForEach-Object {
    $relative = [IO.Path]::GetRelativePath($root, $_.FullName).Replace('\','/')
    $versions[$relative] = $_.VersionInfo.FileVersion
    if ($_.Name -match '^(python3\d+|libssl.*|libcrypto.*|Qt6Core)\.dll$') {
      Write-Output "$relative $($versions[$relative])"
    }
  }
New-Item -ItemType Directory -Path evidence -Force | Out-Null
$versions | ConvertTo-Json | Set-Content evidence/versions.json -Encoding utf8
python packaging/runtime.py evidence/versions.json
if ($LASTEXITCODE -ne 0) { throw 'Native runtime version mismatch' }
python packaging/sbom.py "$root" > evidence/windows.cdx.json
if ($LASTEXITCODE -ne 0) { throw 'Native inventory mismatch' }
Copy-Item "$root\notices\build-inventory.txt" evidence -Force
$rows = Get-Content "$root\notices\native-inventory.json" -Raw | ConvertFrom-Json
foreach ($path in $versions.Keys) {
  if ($path -notin $rows.path) { throw "Untracked installed binary $path" }
}
