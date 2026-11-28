<#
.SYNOPSIS
  Windows equivalent of the Makefile.  Usage:  .\scripts\dev.ps1 <target>
  Targets: sync, lint, format, typecheck, unit, adversarial, test, check-pins, check-updates,
           fetch-data, eval, audit, sbom, test-integration, ci, hooks, up, down, logs, clean

.NOTES
  Docker targets and integration tests need the Docker engine. If `docker` is not available on
  Windows, they run inside WSL (distribution from $env:HUNTAGENT_WSL_DISTRO, default "Ubuntu")
  via the Makefile, where the compose ports are reachable on localhost. The WSL side uses its own
  virtualenv (~/.venvs/huntagent) so it never touches the Windows .venv.
#>
param([Parameter(Position = 0)][string]$Target = "help")

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function Invoke-Step([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "'$Exe $($Arguments -join ' ')' failed with exit code $LASTEXITCODE" }
}

function Test-WindowsDocker {
    return [bool](Get-Command docker -ErrorAction SilentlyContinue)
}

function Invoke-InWsl([string]$MakeTarget) {
    $distro = if ($env:HUNTAGENT_WSL_DISTRO) { $env:HUNTAGENT_WSL_DISTRO } else { "Ubuntu" }
    if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) {
        throw "Neither Docker for Windows nor WSL is available. Install Docker Desktop or WSL2 + Docker Engine."
    }
    $inner = 'export PATH="$HOME/.local/bin:$PATH" UV_PROJECT_ENVIRONMENT="$HOME/.venvs/huntagent" && make ' + $MakeTarget
    & wsl -d $distro --cd $RepoRoot -- bash -c $inner
    if ($LASTEXITCODE -ne 0) { throw "make $MakeTarget (WSL $distro) failed with exit code $LASTEXITCODE" }
}

function Invoke-DockerTarget([string]$MakeTarget, [string[]]$DockerArgs) {
    if (Test-WindowsDocker) { Invoke-Step docker $DockerArgs } else { Invoke-InWsl $MakeTarget }
}

switch ($Target) {
    "sync"      { Invoke-Step uv @("sync", "--frozen") }
    "lint"      { Invoke-Step uv @("run", "ruff", "check", "."); Invoke-Step uv @("run", "ruff", "format", "--check", ".") }
    "format"    { Invoke-Step uv @("run", "ruff", "format", "."); Invoke-Step uv @("run", "ruff", "check", "--fix", ".") }
    "typecheck" { Invoke-Step uv @("run", "mypy", "src", "tests", "scripts") }
    "unit"      { Invoke-Step uv @("run", "pytest", "tests/unit") }
    "adversarial" { Invoke-Step uv @("run", "pytest", "tests/adversarial") }
    "check-pins" { Invoke-Step uv @("run", "python", "scripts/images.py", "check") }
    "check-updates" { Invoke-Step uv @("run", "python", "scripts/images.py", "updates") }
    "fetch-data" { Invoke-Step uv @("run", "python", "scripts/fetch_otrf.py") }
    "eval" {
        Invoke-Step uv @("run", "python", "scripts/fetch_otrf.py")
        Invoke-Step uv @("run", "python", "scripts/normalization_report.py", "data/datasets/otrf")
    }
    "ci"        { Invoke-InWsl "ci" }      # local CI needs docker + git: always runs in WSL
    "hooks"     { Invoke-InWsl "hooks" }
    "audit" {
        Invoke-Step uv @("export", "--frozen", "--no-dev", "--no-emit-project", "--format", "requirements-txt", "-o", ".requirements.lock.txt")
        Invoke-Step uv @("tool", "run", "pip-audit==2.10.1", "-r", ".requirements.lock.txt", "--require-hashes", "--disable-pip", "--strict")
    }
    "sbom" {
        Invoke-Step uv @("export", "--frozen", "--no-dev", "--no-emit-project", "--format", "requirements-txt", "-o", ".requirements.lock.txt")
        Invoke-Step uv @("tool", "run", "--from", "cyclonedx-bom==9.0.0", "cyclonedx-py", "requirements", ".requirements.lock.txt", "--output-format", "JSON", "-o", "sbom.cdx.json")
    }
    "test"      { & $PSCommandPath lint; & $PSCommandPath typecheck; & $PSCommandPath unit; & $PSCommandPath adversarial }
    "test-integration" {
        if (Test-WindowsDocker) {
            $env:HUNTAGENT_RUN_INTEGRATION = "1"
            try { Invoke-Step uv @("run", "pytest", "-m", "integration") } finally { Remove-Item Env:HUNTAGENT_RUN_INTEGRATION }
        } else {
            Invoke-InWsl "test-integration"
        }
    }
    "up"        { Invoke-DockerTarget "up" @("compose", "up", "-d", "--build", "--wait") }
    "down"      { Invoke-DockerTarget "down" @("compose", "down") }
    "logs"      { Invoke-DockerTarget "logs" @("compose", "logs", "-f") }
    "clean"     { Invoke-DockerTarget "clean" @("compose", "down", "-v") }
    default     { Get-Help $PSCommandPath; exit 1 }
}
