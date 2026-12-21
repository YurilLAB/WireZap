# Build the per-user x64 installer with JDK 17 and WiX 3 on Windows.
param([Parameter(Mandatory)][string]$Payload, [Parameter(Mandatory)][string]$OutputDir)

$ErrorActionPreference = 'Stop'
$payload = (Resolve-Path -LiteralPath $Payload).Path
$outputDir = [IO.Path]::GetFullPath($OutputDir)
$releaseVersion = (Select-String -Path gradle.properties -Pattern '^wirezapVersion=([0-9]+\.[0-9]+\.[0-9]+)$').Matches.Groups[1].Value
if (!$releaseVersion -or !(Test-Path "$payload\tools\wirezap-js-calls.exe") -or !(Get-ChildItem "$payload\plugin\*.zap")) {
    throw 'Missing release version, Windows component or add-ons'
}
# Keep the upgrade code stable across versions. Retain java.exe for app\zap.bat.
$jar = @(Get-ChildItem -LiteralPath $payload -Filter 'zap-*.jar' -File)
if ($jar.Count -ne 1) { throw "Expected one WireZap core JAR" }
& "$env:JAVA_HOME\bin\jpackage.exe" --type msi --name WireZap --app-version $releaseVersion `
    --vendor YurilLAB --description "WireZap desktop" --dest $outputDir `
    --input $payload --main-jar $jar[0].Name --icon "$payload\zap.ico" `
    --jlink-options '--strip-debug --no-man-pages --no-header-files --compress=2' `
    --win-upgrade-uuid 528926ef-498f-4c68-989a-ec7ec9ff2c56 --win-per-user-install `
    --win-menu --win-menu-group WireZap --win-shortcut --win-shortcut-prompt --win-dir-chooser `
    --win-help-url https://github.com/YurilLAB/WireZap/issues `
    --win-update-url https://github.com/YurilLAB/WireZap/releases/latest
if ($LASTEXITCODE) { throw "jpackage failed ($LASTEXITCODE)" }
$msi = "WireZap_${releaseVersion}_Windows_x64.msi"
Rename-Item -LiteralPath "$outputDir\WireZap-$releaseVersion.msi" -NewName $msi
Get-Item "$outputDir\$msi" | Select-Object Name, Length
