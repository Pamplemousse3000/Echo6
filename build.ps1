param(
    [switch]$Test,
    [switch]$Bench,
    [switch]$InstallC,
    [string]$Prefix = "C:\msys64\ucrt64"
)

$ErrorActionPreference = "Stop"

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$Command,
        [string[]]$Arguments = @()
    )
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Command failed (exit code $LASTEXITCODE): $Command $($Arguments -join ' ')" -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

New-Item -ItemType Directory -Force -Path "build" | Out-Null

# 1. Compile echo6_aead.c without AVX/AVX2 to prevent VEX/SSE transition penalties with SHA-NI
Invoke-Native "gcc" @("-O3", "-msse4.1", "-msha", "-mno-avx", "-mno-avx2", "-Icore/include", "-c", "core/src/echo6_aead.c", "-o", "build/echo6_aead.o")

# 2. Build main shared library + import library for C linking (-lecho6)
Invoke-Native "gcc" @("-O3", "-march=native", "-Icore/include", "-shared", "-o", "build/echo6.dll", "core/src/echo6.c", "build/echo6_aead.o", "core/src/echo6_file.c", "core/src/echo6_pq.c", "-lbcrypt", "-Wl,--out-implib,build/libecho6.dll.a")

# 3. Stage DLL inside Python package directory so `pip install .` bundles it automatically
Copy-Item "build/echo6.dll" "bindings/python/echo6.dll" -Force

# 4. Build C test, audit & benchmark binaries
Invoke-Native "gcc" @("-O3", "-march=native", "-Icore/include", "-o", "build/test_kat.exe", "tests/c/test_kat.c", "core/src/echo6.c")
Invoke-Native "gcc" @("-O3", "-march=native", "-Icore/include", "-o", "build/audit_echo6.exe", "tests/c/audit_echo6.c", "core/src/echo6.c", "build/echo6_aead.o", "-lbcrypt")
Invoke-Native "gcc" @("-O3", "-march=native", "-Icore/include", "-o", "build/test_pq.exe", "tests/c/test_pq.c", "core/src/echo6.c", "build/echo6_aead.o", "core/src/echo6_pq.c", "-lbcrypt")

if (Test-Path "tests/c/bench_echo6.c") {
    Invoke-Native "gcc" @("-O3", "-march=native", "-Icore/include", "-o", "build/bench_echo6.exe", "tests/c/bench_echo6.c", "core/src/echo6.c")
}

Write-Host "[OK] Build completed in build/" -ForegroundColor Green

# 5. Optional global C library installation
if ($InstallC) {
    Copy-Item "core\include\*.h" "$Prefix\include\" -Force
    Copy-Item "build\echo6.dll" "$Prefix\bin\echo6.dll" -Force
    Copy-Item "build\libecho6.dll.a" "$Prefix\lib\libecho6.dll.a" -Force
    Write-Host "[OK] C headers and library installed globally to $Prefix (compile anywhere with: gcc app.c -lecho6)" -ForegroundColor Cyan
}

# 6. Optional full C + Python test suite execution
if ($Test) {
    Write-Host "`n=== RUNNING C TEST SUITE ===" -ForegroundColor Yellow
    Invoke-Native ".\build\test_kat.exe"
    Invoke-Native ".\build\audit_echo6.exe"
    Invoke-Native ".\build\test_pq.exe"

    Write-Host "`n=== RUNNING PYTHON TEST SUITE ===" -ForegroundColor Yellow
    $pyTests = Get-ChildItem -Path "tests" -Recurse -Filter "*.py" | Sort-Object Name
    if ($pyTests.Count -eq 0) {
        Write-Host "[WARN] No Python test files found in tests/" -ForegroundColor DarkYellow
    }
    foreach ($script in $pyTests) {
        Write-Host "`n--- Running $($script.Name) ---" -ForegroundColor Cyan
        Invoke-Native "python" @($script.FullName)
    }

    Write-Host "`n[OK] ALL C AND PYTHON TESTS PASSED!" -ForegroundColor Green
}

# 7. Optional native 1 GB benchmark
if ($Bench -and (Test-Path ".\build\bench_echo6.exe")) {
    Write-Host "`n=== RUNNING NATIVE C BENCHMARK ===" -ForegroundColor Yellow
    Invoke-Native ".\build\bench_echo6.exe"
}