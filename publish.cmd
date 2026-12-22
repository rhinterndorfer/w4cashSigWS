@echo off
setlocal
set "SEVEN_ZIP=C:\Program Files\7-Zip\7z.exe"
cd /d "%~dp0"

if not exist "publish" mkdir "publish"
if exist "publish\w4cashSig.zip" del /f /q "publish\w4cashSig.zip"
if exist "publish\release" rmdir /s /q "publish\release"

"C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" .\w4cashSig\w4cashSig.csproj /t:Build /p:Configuration=Release /p:Platform="x86" /p:OutDir="%~dp0\publish\release"

pushd publish\release
"%SEVEN_ZIP%" a -mx=9 "..\w4cashSig.zip" *
popd

if errorlevel 1 (
    echo Publish failed: 7z exited with error.
    exit /b 1
)

echo Publish OK: publish\portal.zip
endlocal
exit /b 0
