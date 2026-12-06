# build.ps1 - Build script for PasswordRotator v0.0.3
# Needs the .NET SDK (dotnet). The sources use current C#, which the .NET Framework csc.exe cannot compile.
Write-Host "Building PasswordRotator v0.0.3..." -ForegroundColor Cyan
$outDir = "./releases/0.0.3"
$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if (-not $dotnet) {
    Write-Host "ERROR: the .NET SDK (dotnet) was not found" -ForegroundColor Red
    exit 1
}
& $dotnet.Source publish (Join-Path $PSScriptRoot 'PasswordRotator.csproj') -c Release -o $outDir --nologo
if ($LASTEXITCODE -eq 0) {
    Write-Host "Build completed successfully!" -ForegroundColor Green
    Write-Host "Executable is located at: $outDir\PasswordRotator.exe" -ForegroundColor Cyan
    Write-Host "File size: $((Get-Item "$outDir\PasswordRotator.exe").Length) bytes" -ForegroundColor Cyan
} else {
    Write-Host "Build failed with exit code: $LASTEXITCODE" -ForegroundColor Red
    exit $LASTEXITCODE
}
