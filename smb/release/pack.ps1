# Builds the permissionreset-smb release archive for Windows and checks it the way an operator
# receives it: extracted into a fresh directory away from the checkout, then run. The archive holds
# permissionreset-smb.exe, permissionreset-smb-gui.exe (the DACL run console) and build-spec.exe
# (the console's plan builder, built from this commit with Go), so the console finds both tools next
# to itself (docs/smb-gui-console.md). Needs Go on PATH, the version go.mod asks for.
#
#   pwsh smb/release/pack.ps1 [-Version X.Y.Z[-suffix]] [-OutDir dist-smb]
#
# Version defaults to <Version> in smb/Directory.Build.props. A given version must carry the same
# X.Y.Z as that file, so a tag cannot ship a binary that reports a different version than the
# source it was built from. The release workflow passes the tag's version; CI passes nothing.
#
# Writes OutDir/permissionreset-smb_vVERSION_windows_amd64.zip and OutDir/SHA256SUMS (sha256sum
# format, so `sha256sum -c SHA256SUMS` works on Linux too). SHA256SUMS lists the zip and each exe
# inside it, so the three exes can be checked after unzipping beside the file
# (`sha256sum -c --ignore-missing SHA256SUMS`). Throws on any failure.
[CmdletBinding()]
param(
    [string]$Version,
    [string]$OutDir = 'dist-smb'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (git rev-parse --show-toplevel).Trim()
if ($LASTEXITCODE -ne 0) { throw 'pack: not inside a git checkout' }

[xml]$props = Get-Content (Join-Path $root 'smb/Directory.Build.props')
$propsVersion = "$($props.Project.PropertyGroup.Version)".Trim()
if (-not $Version) { $Version = $propsVersion }
if ($Version -notmatch '^(\d+\.\d+\.\d+)(-[0-9A-Za-z.-]+)?$') {
    throw "pack: version '$Version' is not X.Y.Z or X.Y.Z-suffix"
}
$core = $Matches[1]
if ($core -ne $propsVersion) {
    throw "pack: version $Version does not match smb/Directory.Build.props ($propsVersion); bump the file first"
}

$name = "permissionreset-smb_v${Version}_windows_amd64"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = (Resolve-Path $OutDir).Path
$stage = Join-Path $out $name
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
$guiStage = Join-Path $out "$name.gui"
if (Test-Path $guiStage) { Remove-Item -Recurse -Force $guiStage }

# Self-contained single file: the target server needs no .NET runtime installed. The PDB is
# embedded so a crash still reports file and line.
#
# The exe is reproducible: the same commit, packed with the same -Version and the SDK pinned in
# smb/global.json, gives the same bytes on a maintainer's machine as on the release runner. The
# release qualified on hardware must be that exe (docs/release-acceptance.md).
# ContinuousIntegrationBuild maps source paths in the embedded PDB to /_/, so the checkout's
# location does not leak into the exe. SourceLink is off because it embeds the clone's origin
# URL, which differs between a fork, an SSH clone and the runner's checkout.
#
# The compiler records the runtime it ran on in the embedded PDB, and it rolls forward to the
# newest 10.0 runtime it can find, so a machine with a newer 10.0 patch than the SDK's own (the
# hosted runner image) gives a different exe. So publish uses a private copy of the SDK pinned in
# smb/global.json, installed by Microsoft's dotnet-install script into a directory of its own
# under the temp directory and reused on later runs, with multilevel lookup off, so the SDK's
# bundled runtime is the only one the compiler can run on. Both are checked before publishing.
$sdkWant = "$((Get-Content -Raw (Join-Path $root 'smb/global.json') | ConvertFrom-Json).sdk.version)"
$dotnetDir = Join-Path ([IO.Path]::GetTempPath()) "permissionreset-smb-dotnet-$sdkWant"
# Not $IsWindows: Windows PowerShell 5.1 lacks it, and strict mode rejects an unset variable.
$onUnix = [Environment]::OSVersion.Platform -eq [PlatformID]::Unix
$dotnetExe = Join-Path $dotnetDir $(if ($onUnix) { 'dotnet' } else { 'dotnet.exe' })
if (-not (Test-Path (Join-Path $dotnetDir "sdk/$sdkWant/dotnet.runtimeconfig.json"))) {
    $installer = Join-Path ([IO.Path]::GetTempPath()) "dotnet-install-$([guid]::NewGuid().ToString('N'))"
    try {
        if ($onUnix) {
            Invoke-WebRequest -UseBasicParsing -Uri 'https://dot.net/v1/dotnet-install.sh' -OutFile "$installer.sh"
            bash "$installer.sh" --version $sdkWant --install-dir $dotnetDir --no-path
        }
        else {
            Invoke-WebRequest -UseBasicParsing -Uri 'https://dot.net/v1/dotnet-install.ps1' -OutFile "$installer.ps1"
            & "$installer.ps1" -Version $sdkWant -InstallDir $dotnetDir -NoPath
        }
        if ($LASTEXITCODE -ne 0) { throw "pack: dotnet-install exited $LASTEXITCODE" }
    }
    finally { Remove-Item -Force "$installer.sh", "$installer.ps1" -ErrorAction SilentlyContinue }
}
$runtimeWant = "$((Get-Content -Raw (Join-Path $dotnetDir "sdk/$sdkWant/dotnet.runtimeconfig.json") | ConvertFrom-Json).runtimeOptions.framework.version)"

$saved = @{}
foreach ($k in 'DOTNET_ROOT', 'DOTNET_MULTILEVEL_LOOKUP', 'DOTNET_ROLL_FORWARD', 'PATH') { $saved[$k] = [Environment]::GetEnvironmentVariable($k) }
# dotnet finds global.json by searching up from the working directory, so publish runs from smb/.
Push-Location (Join-Path $root 'smb')
try {
    $env:DOTNET_ROOT = $dotnetDir
    $env:DOTNET_MULTILEVEL_LOOKUP = '0'
    $env:DOTNET_ROLL_FORWARD = $null
    $env:PATH = $dotnetDir + [IO.Path]::PathSeparator + $env:PATH

    $sdkHave = "$(& $dotnetExe --version)".Trim()
    if ($LASTEXITCODE -ne 0 -or $sdkHave -ne $sdkWant) {
        throw "pack: needs .NET SDK $sdkWant (smb/global.json), found '$sdkHave' in $dotnetDir"
    }
    # Every Microsoft.NETCore.App the private SDK copy sees, whatever its major version, so the
    # check does not go stale on the next framework move: it must be exactly the SDK's own.
    $runtimes = @(& $dotnetExe --list-runtimes | ForEach-Object {
        if ($_ -match '^Microsoft\.NETCore\.App (\d+\.\d+\.\d+\S*) ') { $Matches[1] } })
    if ($runtimes.Count -ne 1 -or $runtimes[0] -ne $runtimeWant) {
        throw "pack: the compiler must see only runtime $runtimeWant (SDK $sdkWant's own), sees: $($runtimes -join ', ')"
    }
    Write-Host "pack: SDK $sdkHave, runtime $runtimeWant, from $dotnetDir"

    # No build servers: a node or compiler server left by another SDK must not do this build.
    & $dotnetExe publish 'src/PermissionReset.Smb/PermissionReset.Smb.csproj' `
        -c Release -r win-x64 --self-contained true --nologo -nodeReuse:false `
        -p:UseSharedCompilation=false `
        -p:PublishSingleFile=true -p:DebugType=embedded -p:Version=$Version `
        -p:ContinuousIntegrationBuild=true -p:EnableSourceLink=false `
        -o $stage
    if ($LASTEXITCODE -ne 0) { throw "pack: dotnet publish exited $LASTEXITCODE" }

    # The run console: win-x64, self-contained, one compressed file (its csproj sets that). The same
    # pinned SDK and reproducibility switches, and the same version, because the console refuses
    # to run a step when the CLI's version differs from its own.
    & $dotnetExe publish 'src/PermissionReset.Smb.Gui/PermissionReset.Smb.Gui.csproj' `
        -c Release --nologo -nodeReuse:false `
        -p:UseSharedCompilation=false -p:DebugType=embedded -p:Version=$Version `
        -p:ContinuousIntegrationBuild=true -p:EnableSourceLink=false `
        -o $guiStage
    if ($LASTEXITCODE -ne 0) { throw "pack: dotnet publish (gui) exited $LASTEXITCODE" }
}
finally {
    Pop-Location
    foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
}

$extra = Get-ChildItem $stage | Where-Object { $_.Name -ne 'permissionreset-smb.exe' }
if ($extra) { throw "pack: publish left more than the exe: $($extra.Name -join ', ')" }
$guiExtra = Get-ChildItem $guiStage | Where-Object { $_.Name -ne 'permissionreset-smb-gui.exe' }
if ($guiExtra) { throw "pack: gui publish left more than the exe: $($guiExtra.Name -join ', ')" }
Move-Item (Join-Path $guiStage 'permissionreset-smb-gui.exe') $stage
Remove-Item -Recurse -Force $guiStage

# build-spec.exe, from this commit: the Go tool the console runs to make the plan. Static, trimmed
# paths, no VCS stamping, and a version, commit and date taken from the commit rather than the
# clock, so the same commit gives the same bytes under the Go toolchain go.mod asks for.
$goExe = Get-Command go -ErrorAction SilentlyContinue
if (-not $goExe) { throw 'pack: go is not on PATH (build-spec.exe is built from this commit)' }
$commitShort = (git -C $root rev-parse --short=12 HEAD).Trim()
$commitIso = [DateTimeOffset]::FromUnixTimeSeconds([long]((git -C $root log -1 --format=%ct).Trim())).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
$goSaved = @{}
foreach ($k in 'GOOS', 'GOARCH', 'CGO_ENABLED') { $goSaved[$k] = [Environment]::GetEnvironmentVariable($k) }
Push-Location $root
try {
    $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
    & $goExe.Source build -trimpath -buildvcs=false `
        -ldflags "-s -w -X main.version=smb-v$Version -X main.commit=$commitShort -X main.date=$commitIso" `
        -o (Join-Path $stage 'build-spec.exe') ./cmd/build_spec/
    if ($LASTEXITCODE -ne 0) { throw "pack: go build build-spec exited $LASTEXITCODE" }
}
finally {
    Pop-Location
    foreach ($k in $goSaved.Keys) { [Environment]::SetEnvironmentVariable($k, $goSaved[$k]) }
}

Copy-Item (Join-Path $root 'smb/README.md') $stage
Copy-Item (Join-Path $root 'docs/smb-gui-console.md') $stage
Copy-Item (Join-Path $root 'LICENSE') $stage

$exeNames = 'permissionreset-smb.exe', 'permissionreset-smb-gui.exe', 'build-spec.exe'
$exeHashes = [ordered]@{}
foreach ($e in $exeNames) {
    $exeHashes[$e] = (Get-FileHash -Algorithm SHA256 (Join-Path $stage $e)).Hash.ToLowerInvariant()
    Write-Host ('pack: {0}: {1:N0} bytes' -f $e, (Get-Item (Join-Path $stage $e)).Length)
}

# Zip by hand rather than with Compress-Archive, which stamps each entry with the file's write
# time and whose entry names differ between Windows PowerShell and PowerShell 7. Entries go in a
# fixed order, with forward slashes, stamped with the commit's time (UTC). The deflate bytes still
# come from the zlib in the .NET runtime that runs this script, so the zip matches only when
# packed under the same PowerShell/.NET major version; the exe hash above is the comparison that
# holds everywhere.
$commitTime = [DateTimeOffset]::FromUnixTimeSeconds([long]((git -C $root log -1 --format=%ct).Trim()))
if ($LASTEXITCODE -ne 0) { throw 'pack: cannot read the commit time' }
$zip = Join-Path $out "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Add-Type -AssemblyName System.IO.Compression
$fs = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
try {
    $archive = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($f in @('LICENSE', 'README.md', 'smb-gui-console.md') + $exeNames) {
            $entry = $archive.CreateEntry("$name/$f", [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $commitTime
            $dst = $entry.Open()
            try {
                $src = [IO.File]::OpenRead((Join-Path $stage $f))
                try { $src.CopyTo($dst) } finally { $src.Dispose() }
            }
            finally { $dst.Dispose() }
        }
    }
    finally { $archive.Dispose() }
}
finally { $fs.Dispose() }
Remove-Item -Recurse -Force $stage

# Smoke-check the archive, not the staging directory.
$check = Join-Path ([IO.Path]::GetTempPath()) "smb-smoke-$([guid]::NewGuid().ToString('N'))"
try {
    Expand-Archive -Path $zip -DestinationPath $check
    $top = @(Get-ChildItem $check)
    if ($top.Count -ne 1 -or $top[0].Name -ne $name) { throw "pack: $name.zip does not unpack into one directory named $name" }
    foreach ($f in @('README.md', 'smb-gui-console.md', 'LICENSE') + $exeNames) {
        if (-not (Test-Path (Join-Path $top[0].FullName $f))) { throw "pack: $name.zip is missing $f" }
    }
    $exe = Join-Path $top[0].FullName 'permissionreset-smb.exe'
    $v = (& $exe version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "pack: version exited $LASTEXITCODE" }
    # The exe is self-contained, so the runtime it prints is the one the SDK published into it.
    $vWant = "permissionreset-smb $core (.NET $runtimeWant)"
    if ($v -ne $vWant) { throw "pack: version printed '$v', want '$vWant'" }
    foreach ($p in 'saclplan.golden.json', 'smbplan.golden.json') {
        & $exe plan (Join-Path $root "cmd/build_spec/testdata/$p") | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "pack: plan $p exited $LASTEXITCODE" }
    }

    # The console's own pipeline, with the shipped tools: build-spec makes a plan from a spec and the
    # CLI accepts it (exit 0, schema 2: the console refuses anything else).
    $bs = Join-Path $top[0].FullName 'build-spec.exe'
    $ErrorActionPreference = 'Continue'   # build-spec prints its version on stderr; 2>&1 would raise under Stop
    $bsv = (& $bs --version 2>&1 | Out-String).Trim()
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE -ne 0 -or $bsv -notmatch [regex]::Escape("build-spec smb-v$Version ")) { throw "pack: build-spec --version printed '$bsv' (exit $LASTEXITCODE), want smb-v$Version" }
    $planFile = Join-Path $check 'smoke-plan.json'
    & $bs --smb-plan (Join-Path $root 'cmd/build_spec/testdata/smbplan-dacl.yaml') | Set-Content -Encoding utf8 $planFile
    if ($LASTEXITCODE -ne 0) { throw "pack: build-spec --smb-plan exited $LASTEXITCODE" }
    if ((Get-Content -Raw $planFile | ConvertFrom-Json).schema -ne 2) { throw 'pack: build-spec --smb-plan did not write a schema 2 plan' }
    & $exe plan $planFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "pack: plan of the build-spec plan exited $LASTEXITCODE" }

    # The console: an x64 GUI-subsystem exe, versioned like the CLI, that starts and stays up with
    # the shipped tools beside it (a self-extract or runtime failure ends the process at once).
    # It is then stopped; no step is run and nothing is written beyond its own extract cache.
    $gui = Join-Path $top[0].FullName 'permissionreset-smb-gui.exe'
    $pe = [IO.File]::ReadAllBytes($gui)
    $peAt = [BitConverter]::ToInt32($pe, 0x3C)
    $machine = [BitConverter]::ToUInt16($pe, $peAt + 4)
    $subsystem = [BitConverter]::ToUInt16($pe, $peAt + 24 + 68)
    if ($machine -ne 0x8664 -or $subsystem -ne 2) { throw ('pack: gui is not an x64 Windows GUI exe (machine 0x{0:X}, subsystem {1})' -f $machine, $subsystem) }
    if (-not $onUnix) {
        $gp = Start-Process -FilePath $gui -PassThru
        try {
            Start-Sleep -Seconds 8
            if ($gp.HasExited) { throw "pack: the console exited within 8 s of starting (exit $($gp.ExitCode))" }
        }
        finally { if (-not $gp.HasExited) { Stop-Process -Id $gp.Id -Force } }
    }
}
finally {
    Remove-Item -Recurse -Force $check -ErrorAction SilentlyContinue
}

$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLowerInvariant()
$sums = "$hash  $name.zip`n"
foreach ($e in $exeNames) { $sums += "$($exeHashes[$e])  $name/$e`n" }
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS'), $sums)
Write-Host "packed $name.zip ($Version)"
Get-Content (Join-Path $out 'SHA256SUMS')
