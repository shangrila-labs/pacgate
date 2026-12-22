@echo off
REM SPDX-License-Identifier: Apache-2.0
REM Self-contained zero-PowerShell uninstaller wrapper for pacgate.
REM Verifies bundled pacgate.exe SHA-256 fail-closed against SHA256SUMS.txt (ANSSI CRYPTO R3).
setlocal EnableExtensions DisableDelayedExpansion

set "BUNDLE_DIR=%~dp0"
set "RC=0"
set "NO_PAUSE="
set "VERBOSE="
set "IS_FR="
call :detect_ui_lang
if defined IS_FR chcp 65001 >nul 2>&1
call :check_flags %*

if not exist "%BUNDLE_DIR%pacgate.exe" goto :try_installed_exe

if not exist "%BUNDLE_DIR%SHA256SUMS.txt" (
    if defined IS_FR (
        echo [ERREUR] SHA256SUMS.txt est introuvable ; désinstallation annulée par sécurité.
    ) else (
        echo [ERROR] SHA256SUMS.txt was not found next to uninstall.cmd; refusing unverified execution.
    )
    set "RC=1"
    goto :finish
)

set "EXPECTED_SHA="
set "DUP_SHA="
for /f "usebackq tokens=1,2,3" %%A in ("%BUNDLE_DIR%SHA256SUMS.txt") do (
    if /i "%%B"=="pacgate.exe" if "%%C"=="" (
        if defined EXPECTED_SHA (
            set "DUP_SHA=1"
        ) else (
            set "EXPECTED_SHA=%%A"
        )
    )
)

if defined DUP_SHA (
    if defined IS_FR (
        echo [ERREUR] Plusieurs empreintes SHA-256 pour pacgate.exe figurent dans SHA256SUMS.txt.
    ) else (
        echo [ERROR] Duplicate SHA-256 entries for pacgate.exe found in SHA256SUMS.txt.
    )
    set "RC=1"
    goto :finish
)

if not defined EXPECTED_SHA (
    if defined IS_FR (
        echo [ERREUR] Aucune empreinte SHA-256 pour pacgate.exe n'a été trouvée dans SHA256SUMS.txt.
    ) else (
        echo [ERROR] No SHA-256 entry for pacgate.exe found in SHA256SUMS.txt.
    )
    set "RC=1"
    goto :finish
)

set "ACTUAL_SHA="
pushd "%BUNDLE_DIR%" >nul 2>&1
if errorlevel 1 (
    if defined IS_FR (
        echo [ERREUR] Impossible d'accéder au dossier "%BUNDLE_DIR%".
    ) else (
        echo [ERROR] Unable to access bundle directory "%BUNDLE_DIR%".
    )
    set "RC=1"
    goto :finish
)
for /f "skip=1 usebackq delims=" %%H in (`""%SystemRoot%\System32\certutil.exe" -hashfile pacgate.exe SHA256"`) do (
    if not defined ACTUAL_SHA set "ACTUAL_SHA=%%H"
)
popd

if not defined ACTUAL_SHA (
    if defined IS_FR (
        echo [ERREUR] Impossible de calculer l'empreinte SHA-256 de pacgate.exe.
    ) else (
        echo [ERROR] Failed to compute SHA-256 hash of pacgate.exe via certutil.exe.
    )
    set "RC=1"
    goto :finish
)

REM Compare hashes strictly under delayed expansion so untrusted SHA256SUMS.txt content
REM cannot inject shell metacharacters during length or equality checks.
set "HASH_OK=0"
setlocal EnableDelayedExpansion
set "EXP=!EXPECTED_SHA!"
set "ACT=!ACTUAL_SHA: =!"
set "SHA_64=!EXP:~63,1!"
set "SHA_65=!EXP:~64,1!"
if defined SHA_64 if not defined SHA_65 (
    if /i "!ACT!"=="!EXP!" (
        if defined VERBOSE (
            echo [OK] Verified pacgate.exe SHA-256: !ACT!
            echo.
        )
        endlocal & set "HASH_OK=1"
        goto :hash_checked
    )
)
if defined IS_FR (
    echo [ERREUR] La vérification SHA-256 de pacgate.exe a échoué.
    echo          Attendue : !EXP!
    echo          Trouvée  : !ACT!
) else (
    echo [ERROR] SHA-256 verification failed for pacgate.exe.
    echo         Expected: !EXP!
    echo         Actual:   !ACT!
)
endlocal

:hash_checked
if not "%HASH_OK%"=="1" (
    set "RC=1"
    goto :finish
)

set "PACGATE_WRAPPER_VERIFIED=1"
"%BUNDLE_DIR%pacgate.exe" uninstall %*
set "RC=%ERRORLEVEL%"
goto :finish

:try_installed_exe
if not exist "%LOCALAPPDATA%\Programs\pacgate\pacgate.exe" (
    if defined IS_FR (
        echo [ERREUR] pacgate.exe est introuvable dans le paquet et dans %LOCALAPPDATA%\Programs\pacgate\.
    ) else (
        echo [ERROR] Neither bundled pacgate.exe nor %LOCALAPPDATA%\Programs\pacgate\pacgate.exe was found.
    )
    set "RC=1"
    goto :finish
)

"%LOCALAPPDATA%\Programs\pacgate\pacgate.exe" uninstall %*
set "RC=%ERRORLEVEL%"

:finish
if not defined NO_PAUSE (
    setlocal EnableDelayedExpansion
    set "CL=!cmdcmdline!"
    if defined CL (
        if /i not "!CL:/c ""=!"=="!CL!" (
            endlocal
            echo.
            pause
            goto :done
        )
    )
    endlocal
)

:done
exit /b %RC%

:detect_ui_lang
set "FIRST_LANG="
for /f "usebackq tokens=3" %%A in (`""%SystemRoot%\System32\reg.exe" query "HKCU\Control Panel\Desktop" /v PreferredUILanguages 2^>nul"`) do (
    if not defined FIRST_LANG set "FIRST_LANG=%%A"
)
if not defined FIRST_LANG (
    for /f "usebackq tokens=3" %%A in (`""%SystemRoot%\System32\reg.exe" query "HKCU\Control Panel\International" /v LocaleName 2^>nul"`) do (
        if not defined FIRST_LANG set "FIRST_LANG=%%A"
    )
)
if not defined FIRST_LANG goto :eof
setlocal EnableDelayedExpansion
set "CHECK_FR="
if /i "!FIRST_LANG:~0,3!"=="fr-" set "CHECK_FR=1"
if /i "!FIRST_LANG!"=="fr" set "CHECK_FR=1"
if /i "!FIRST_LANG:~0,3!"=="fr\" set "CHECK_FR=1"
if defined CHECK_FR (
    endlocal & set "IS_FR=1"
) else (
    endlocal
)
goto :eof

:check_flags
if "%~1"=="" goto :eof
if /i "%~1"=="--yes" set "NO_PAUSE=1"
if /i "%~1"=="-y" set "NO_PAUSE=1"
if /i "%~1"=="--dry-run" set "NO_PAUSE=1"
if /i "%~1"=="--stop-only" set "NO_PAUSE=1"
if /i "%~1"=="--help" set "NO_PAUSE=1"
if /i "%~1"=="-h" set "NO_PAUSE=1"
if /i "%~1"=="--verbose" set "VERBOSE=1"
shift
goto :check_flags
