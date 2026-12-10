New-Item -ItemType Directory -Force -Path "build" | Out-Null
gcc -O3 -march=native -Icore/include -shared -o build/echo6.dll core/src/echo6.c core/src/echo6_aead.c core/src/echo6_file.c -lbcrypt
gcc -O3 -march=native -Icore/include -o build/test_kat.exe tests/c/test_kat.c core/src/echo6.c
gcc -O3 -march=native -Icore/include -o build/audit_echo6.exe tests/c/audit_echo6.c core/src/echo6.c core/src/echo6_aead.c -lbcrypt
gcc -O3 -march=native -Icore/include -shared -o build/echo6.dll core/src/echo6.c core/src/echo6_aead.c core/src/echo6_file.c core/src/echo6_pq.c -lbcrypt
gcc -O3 -march=native -Icore/include -o build/test_pq.exe tests/c/test_pq.c core/src/echo6.c core/src/echo6_aead.c core/src/echo6_pq.c -lbcrypt
Write-Host "[OK] Build completed in build/" -ForegroundColor Green