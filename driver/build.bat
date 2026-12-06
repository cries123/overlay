@echo off
setlocal

set KIT=C:\Program Files (x86)\Windows Kits\10
set SDK_VER=10.0.26100.0
set MSVC=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025

set CC="%MSVC%\bin\Hostx64\x64\cl.exe"
set LD="%MSVC%\bin\Hostx64\x64\link.exe"

set INCLUDES=/I"%KIT%\Include\%SDK_VER%\km" /I"%KIT%\Include\%SDK_VER%\shared" /I"%KIT%\Include\%SDK_VER%\ucrt" /I"%MSVC%\include"
set LIBS=/LIBPATH:"%KIT%\Lib\%SDK_VER%\km\x64" /LIBPATH:"%MSVC%\lib\x64" ntoskrnl.lib hal.lib

echo [*] compiling read.c ...
%CC% /c /kernel /W4 /WX /GS- /Zl /Oi /O2 /D_AMD64_ %INCLUDES% read.c /Fo:read.obj
if errorlevel 1 goto fail

echo [*] linking read.sys ...
%LD% /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /OUT:read.sys read.obj %LIBS% /NODEFAULTLIB
if errorlevel 1 goto fail

echo [+] built read.sys
del read.obj 2>nul
goto end

:fail
echo [!] build failed
exit /b 1

:end
