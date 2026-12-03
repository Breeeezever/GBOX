# Builds only into a new/empty caller-supplied directory under the task work/.
# Requires ../go-task.ps1, the prepared portable Go toolchain, cached modules, tar.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$StagingDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$workRoot = [IO.Path]::GetFullPath((Split-Path -Parent $repoRoot))
$goTask = Join-Path $workRoot 'go-task.ps1'
if (-not (Test-Path -LiteralPath $goTask -PathType Leaf)) {
    throw 'Missing ../go-task.ps1: supply the prepared portable Go workspace first.'
}
$tar = (Get-Command tar.exe -ErrorAction Stop).Source
if ($PSVersionTable.PSEdition -eq 'Core') {
    $shellExecutable = Join-Path $PSHOME 'pwsh.exe'
} else {
    $shellExecutable = Join-Path $PSHOME 'powershell.exe'
}
if (-not [IO.Path]::IsPathRooted($StagingDir)) {
    $StagingDir = Join-Path (Get-Location).ProviderPath $StagingDir
}
$stagePath = [IO.Path]::GetFullPath($StagingDir).TrimEnd([char[]]@('\', '/'))
$comparison = [StringComparison]::OrdinalIgnoreCase
$separator = [IO.Path]::DirectorySeparatorChar
if (-not $stagePath.StartsWith($workRoot + $separator, $comparison)) {
    throw 'StagingDir must be a new or empty subdirectory of this task work/ directory.'
}
if ($stagePath.Equals($repoRoot, $comparison) -or $stagePath.StartsWith($repoRoot + $separator, $comparison)) {
    throw 'StagingDir must be outside the source checkout to avoid recursive source copies.'
}
# Never delete existing content. Refuse links, including staging parent links.
$probePath = $stagePath
while (-not $probePath.Equals($workRoot, $comparison)) {
    if (Test-Path -LiteralPath $probePath) {
        $probe = Get-Item -LiteralPath $probePath -Force
        if (($probe.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Staging path contains a reparse point: $probePath"
        }
        if (-not $probe.PSIsContainer) { throw "Not a staging directory: $probePath" }
    }
    $probePath = Split-Path -Parent $probePath
}
if ((Test-Path -LiteralPath $stagePath) -and @(Get-ChildItem -LiteralPath $stagePath -Force).Count -ne 0) {
    throw 'StagingDir is not empty; use a new directory. Existing files are never removed.'
}
$versionSource = [IO.File]::ReadAllText((Join-Path $repoRoot 'internal/model/model.go'))
$versionMatch = [regex]::Match($versionSource, 'const Version = "([0-9]+[.][0-9]+[.][0-9]+)"')
if (-not $versionMatch.Success) { throw 'Cannot read model.Version.' }
$version = $versionMatch.Groups[1].Value
$bundleName = 'vpskit-' + $version
$bundlePath = Join-Path $stagePath $bundleName
$sourcePath = Join-Path $bundlePath 'source'
New-Item -ItemType Directory -Path $sourcePath -Force | Out-Null

function Copy-SourceItem([string]$RelativePath) {
    $itemPath = Join-Path $repoRoot $RelativePath
    if (-not (Test-Path -LiteralPath $itemPath)) { throw "Source item missing: $RelativePath" }
    $items = @((Get-Item -LiteralPath $itemPath -Force))
    if ($items[0].PSIsContainer) { $items += @(Get-ChildItem -LiteralPath $itemPath -Recurse -Force) }
    foreach ($item in $items) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing source reparse point: $($item.FullName)"
        }
        if ($item.Name.Contains([string][char]10) -or $item.Name.Contains([string][char]13)) { throw 'Unsafe source filename.' }
    }
    Copy-Item -LiteralPath $itemPath -Destination (Join-Path $sourcePath $RelativePath) -Recurse
}

$environmentNames = @('GOOS', 'GOARCH', 'CGO_ENABLED', 'GOPROXY', 'GOSUMDB', 'GOFLAGS', 'GOWORK', 'GO111MODULE', 'GOENV')
$savedEnvironment = @{}
foreach ($name in $environmentNames) { $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
Push-Location -LiteralPath $repoRoot
try {
    # The wrapper supplies workspace caches and GOTOOLCHAIN=local. Missing cached
    # dependencies fail without fetching modules or a different Go toolchain.
    $env:GOOS = 'linux'
    $env:CGO_ENABLED = '0'
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOFLAGS = ''
    $env:GOWORK = 'off'
    $env:GO111MODULE = 'on'
    $env:GOENV = 'off'
    foreach ($architecture in @('amd64', 'arm64')) {
        $env:GOARCH = $architecture
        $destination = Join-Path $bundlePath ('vpskit-linux-' + $architecture)
        Write-Host "Building linux/$architecture with cached dependencies..."
        # A child PowerShell contains go-task.ps1's exit $LASTEXITCODE so that our
        # archiving and environment restoration always remain in this process.
        & $shellExecutable -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $goTask build -mod=readonly -trimpath -buildvcs=false -o $destination ./cmd/vpskit
        if ($LASTEXITCODE -ne 0) { throw "linux/$architecture build failed ($LASTEXITCODE). Partial staging remains for inspection." }
    }
    foreach ($name in @('cmd', 'internal', 'docs', 'tests', 'scripts', 'third-party', 'evidence', 'go.mod', 'go.sum', 'CONTRACT.md', 'README.md', 'TEST-REPORT.md', 'LICENSE', 'THIRD-PARTY-NOTICES.md', 'install.sh')) {
        Copy-SourceItem $name
    }
    foreach ($name in @('install.sh', 'README.md', 'TEST-REPORT.md', 'LICENSE', 'THIRD-PARTY-NOTICES.md')) {
        Copy-Item -LiteralPath (Join-Path $sourcePath $name) -Destination (Join-Path $bundlePath $name)
    }
    foreach ($name in @('third-party','evidence')) { Copy-Item -LiteralPath (Join-Path $sourcePath $name) -Destination (Join-Path $bundlePath $name) -Recurse }
    # Preserve licenses for the Go runtime and linked modules in the binary
    # distribution; this project's LICENSE covers only its independent source.
    $noticePath = Join-Path $bundlePath 'third-party'
    New-Item -ItemType Directory -Path $noticePath -Force | Out-Null
    $goDirectories = @(& $shellExecutable -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $goTask env GOROOT GOMODCACHE)
    if ($LASTEXITCODE -ne 0 -or $goDirectories.Count -ne 2) { throw 'Cannot locate Go runtime or module cache.' }
    foreach ($notice in @('LICENSE', 'PATENTS')) {
        $noticeSource = Join-Path $goDirectories[0] $notice
        if (Test-Path -LiteralPath $noticeSource -PathType Leaf) {
            Copy-Item -LiteralPath $noticeSource -Destination (Join-Path $noticePath ('go-' + $notice))
        } elseif ($notice -eq 'LICENSE') { throw 'Go runtime LICENSE missing.' }
    }
    # Build metadata lists linked dependencies without loading the module graph.
    # go list -m all would unnecessarily query uncached test/tool dependencies.
    $buildInfo = @(& $shellExecutable -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $goTask version -m (Join-Path $bundlePath 'vpskit-linux-amd64'))
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read linked dependency metadata.' }
    foreach ($buildLine in $buildInfo) {
        $dependency = [regex]::Match($buildLine, '^\s+dep\s+(\S+)\s+(\S+)\s')
        if (-not $dependency.Success) { continue }
        $modulePath = $dependency.Groups[1].Value
        $moduleVersion = $dependency.Groups[2].Value
        # Go's module-cache escaping turns uppercase letters into !lowercase.
        $escapedPath = [regex]::Replace($modulePath, '[A-Z]', { param($m) '!' + $m.Value.ToLowerInvariant() })
        $escapedVersion = [regex]::Replace($moduleVersion, '[A-Z]', { param($m) '!' + $m.Value.ToLowerInvariant() })
        $moduleDirectory = Join-Path $goDirectories[1] ($escapedPath + '@' + $escapedVersion)
        $moduleName = $modulePath.Replace('/', '_') + '-' + $moduleVersion
        $moduleNotices = Join-Path $noticePath $moduleName
        New-Item -ItemType Directory -Path $moduleNotices | Out-Null
        foreach ($notice in @('LICENSE', 'PATENTS', 'NOTICE')) {
            $noticeSource = Join-Path $moduleDirectory $notice
            if (Test-Path -LiteralPath $noticeSource -PathType Leaf) {
                Copy-Item -LiteralPath $noticeSource -Destination (Join-Path $moduleNotices $notice)
            } elseif ($notice -eq 'LICENSE') { throw "Dependency LICENSE missing: $modulePath" }
        }
    }
    $manifestLines = @(Get-ChildItem -LiteralPath $bundlePath -File -Recurse | Sort-Object FullName | ForEach-Object {
        $relative = $_.FullName.Substring($bundlePath.Length + 1).Replace('\', '/')
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $hash + '  ' + $relative
    })
    $utf8 = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText((Join-Path $bundlePath 'SHA256SUMS'), ($manifestLines -join [char]10) + [char]10, $utf8)
    $archiveName = $bundleName + '-linux-amd64-arm64.tar.gz'
    $archivePath = Join-Path $stagePath $archiveName
    & $tar -czf $archivePath -C $stagePath $bundleName
    if ($LASTEXITCODE -ne 0) { throw "tar failed ($LASTEXITCODE). Partial staging remains for inspection." }
    $archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $stagePath 'SHA256SUMS'), $archiveHash + '  ' + $archiveName + [char]10, $utf8)
    Write-Host "Distribution: $archivePath"
    Write-Host "Archive manifest: $(Join-Path $stagePath 'SHA256SUMS')"
    Write-Host 'No system services, installed binaries or output deliverables were changed.'
} finally {
    Pop-Location
    foreach ($name in $environmentNames) { [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process') }
}
