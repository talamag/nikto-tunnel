param(
    [Parameter(Mandatory = $true)][string]$Kit,
    [Parameter(Mandatory = $true)][string]$Go,
    [string]$JavaHome
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $Kit 'apk-build'
$assets = Join-Path $build 'assets'
$classes = Join-Path $build 'classes'
$dex = Join-Path $build 'dex'
$tools = Join-Path $Kit 'android-15'
$platform = Join-Path $Kit 'android-35/android.jar'
$compiler = Join-Path $Kit 'ecj.jar'
$zxing = Join-Path $Kit 'zxing-core-3.5.4.jar'

if (!$JavaHome) {
    $javaPackage = Get-ChildItem -LiteralPath $Kit -Directory |
        Where-Object Name -Like 'zulu*-win_x64' | Select-Object -First 1
    if (!$javaPackage) { throw 'Set JavaHome to a Java 17 installation.' }
    $JavaHome = $javaPackage.FullName
}
$java = Join-Path $JavaHome 'bin/java.exe'
$keytool = Join-Path $JavaHome 'bin/keytool.exe'
$aapt = Join-Path $tools 'aapt2.exe'
$align = Join-Path $tools 'zipalign.exe'
$lambdaStubs = Join-Path $tools 'core-lambda-stubs.jar'
$r8 = Join-Path $tools 'lib/d8.jar'
$signer = Join-Path $tools 'lib/apksigner.jar'
foreach ($required in @($Go, $java, $keytool, $compiler, $zxing, $platform, $aapt, $align, $lambdaStubs, $r8, $signer)) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) { throw "Missing build input $required" }
}
if ((Get-FileHash -LiteralPath $zxing -Algorithm SHA256).Hash -ne
    '71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13') {
    throw 'ZXing library checksum mismatch.'
}
New-Item -ItemType Directory -Path $build, $assets, $classes, $dex -Force | Out-Null

$native = Join-Path $build 'libnikto.so'
Push-Location -LiteralPath $root
try {
    $env:GOOS = 'android'
    $env:GOARCH = 'arm64'
    $env:CGO_ENABLED = '0'
    $env:GOTOOLCHAIN = 'local'
    $env:GOPROXY = 'off'
    & $Go build -buildvcs=false -trimpath -buildmode=pie '-ldflags=-s -w' -o $native .
} finally {
    Pop-Location
}

Copy-Item -LiteralPath (Join-Path $root 'ios/Nikto/PilotCertificate.crt') -Destination $assets -Force
$licenses = Join-Path $assets 'licenses'
New-Item -ItemType Directory -Path $licenses -Force | Out-Null
foreach ($file in @('ZXing-LICENSE.txt', 'ZXing-NOTICE.txt')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('licenses/' + $file)) -Destination $licenses -Force
}
$resources = Join-Path $build 'resources.zip'
$resourceApk = Join-Path $build 'resources.apk'
$manifest = Join-Path $PSScriptRoot 'AndroidManifest.xml'
& $aapt compile --dir (Join-Path $PSScriptRoot 'res') -o $resources
& $aapt link --manifest $manifest -I $platform -A $assets -o $resourceApk $resources

$source = Join-Path $PSScriptRoot 'src/ir/nikto/tunnel/pilot'
$bootClasspath = @($platform, $lambdaStubs) -join [System.IO.Path]::PathSeparator
$sources = (Get-ChildItem -LiteralPath $source -File -Filter '*.java').FullName
& $java -jar $compiler -source 1.8 -target 1.8 -encoding UTF-8 -nowarn -proc:none `
    -bootclasspath $bootClasspath -classpath $zxing -d $classes @sources
$classArchive = Join-Path $build 'classes.jar'
python -m zipfile -c $classArchive (Join-Path $classes 'ir')
& $java -cp $r8 com.android.tools.r8.D8 --release --min-api 29 --lib $platform --output $dex $classArchive $zxing

$unsigned = Join-Path $build 'unsigned.apk'
$aligned = Join-Path $build 'aligned.apk'
@'
from pathlib import Path
from zipfile import ZipFile, ZIP_STORED
import shutil
import sys

resources, output, dex, native = map(Path, sys.argv[1:])
shutil.copyfile(resources, output)
with ZipFile(output, "a", compression=ZIP_STORED) as apk:
    apk.write(dex, "classes.dex")
    apk.write(native, "lib/arm64-v8a/libnikto.so")
'@ | python - $resourceApk $unsigned (Join-Path $dex 'classes.dex') $native
& $align -P 16 -f 4 $unsigned $aligned

$signing = Join-Path $PSScriptRoot '.signing'
$keystore = Join-Path $signing 'nikto-pilot.p12'
$pass = Join-Path $signing 'password.secret'
New-Item -ItemType Directory -Path $signing -Force | Out-Null
if (!(Test-Path -LiteralPath $keystore)) {
    $password = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    [System.IO.File]::WriteAllText($pass, $password)
    & $keytool -genkeypair -noprompt -storetype PKCS12 -keystore $keystore `
        '-storepass:file' $pass '-keypass:file' $pass -alias nikto-pilot `
        -keyalg RSA -keysize 3072 -validity 3650 -dname 'CN=Nikto Android Pilot'
}
if (!(Test-Path -LiteralPath $pass)) { throw 'The pilot keystore password file is missing.' }

$signed = Join-Path $build 'signed.apk'
& $java -jar $signer sign --ks $keystore --ks-key-alias nikto-pilot --ks-pass "file:$pass" `
    --v1-signing-enabled false --v2-signing-enabled true `
    --v3-signing-enabled true --v4-signing-enabled false --out $signed $aligned
& $java -jar $signer verify --verbose --min-sdk-version 29 $signed
& $align -c -P 16 4 $signed
& $aapt dump badging $signed

[xml]$manifestXml = Get-Content -LiteralPath $manifest -Raw
$version = $manifestXml.DocumentElement.GetAttribute('versionName', 'http://schemas.android.com/apk/res/android')
$release = Join-Path $root "dist/Nikto-Android-$version-arm64.apk"
Copy-Item -LiteralPath $signed -Destination $release -Force
Get-FileHash -Algorithm SHA256 -LiteralPath $release
