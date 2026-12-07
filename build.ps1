# Builds "AO NPC Recorder.exe" for .NET Framework 4.8 (built into Windows 10/11).
# Needs any .NET SDK (only for its C# compiler): https://dotnet.microsoft.com/download
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdk = (& dotnet --list-sdks | Select-Object -Last 1) -replace '^(\S+) \[(.+)\]$', '$2\$1'
$csc = Join-Path $sdk 'Roslyn\bincore\csc.dll'
if (-not (Test-Path $csc)) { throw "C# compiler not found at $csc" }
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$refs = 'mscorlib', 'System', 'System.Core', 'System.Numerics', 'System.Runtime.Serialization', 'System.Xml', 'System.Drawing', 'System.Windows.Forms' |
    ForEach-Object { "-r:$fw\$_.dll" }
# the library's own file list (its folder also holds files the project does not compile)
$proj = Join-Path $root 'third_party\AOtomation.Messaging\SmokeLounge.AOtomation.Messaging'
$lib = Select-String -Path (Join-Path $proj 'SmokeLounge.AOtomation.Messaging.csproj') -Pattern 'Compile Include="([^"]+)"' -AllMatches |
    ForEach-Object { $_.Matches } | ForEach-Object { [IO.Path]::GetFullPath((Join-Path $proj $_.Groups[1].Value)) }
$sources = @(Get-ChildItem (Join-Path $root 'src') -Filter *.cs | ForEach-Object FullName) + $lib
$out = Join-Path $root 'bin'
New-Item -ItemType Directory -Force $out | Out-Null
$rsp = Join-Path $out 'sources.rsp'
$sources | ForEach-Object { '"' + $_ + '"' } | Set-Content -Encoding UTF8 $rsp
& dotnet $csc -noconfig -nostdlib -nologo -optimize -langversion:7.3 -target:winexe -main:Recorder `
    "-out:$out\AO NPC Recorder.exe" "-win32manifest:$root\src\app.manifest" @refs `
    -nowarn:0168,0169,0414,0649,1998,0219,0108,0114,1591,0618,8019 "@$rsp"
if ($LASTEXITCODE -ne 0) { throw "build failed" }
Copy-Item (Join-Path $root 'third_party\AOtomation.Messaging\COPYING') (Join-Path $out 'COPYING-AOtomation.txt')
Write-Host "Built $out\AO NPC Recorder.exe"
