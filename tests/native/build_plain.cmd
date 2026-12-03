@rem builds tests\data\native\vmp_target_plain.exe (x64) and vmp_target_plain32.exe (x86): vmp_target.c without
@rem VMProtect (MSVC), for the native snapshot's test and the unpacker's (tests\tools\xorpack.py packs them)
@set VC=%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat
@call "%VC%" x64 >nul
@cl /nologo /O2 /GS- /I "%~dp0." "%~dp0..\data\vmp311\vmp_target.c" /Fe"%~dp0..\data\native\vmp_target_plain.exe" /Fo"%TEMP%\\" /link /DYNAMICBASE
@call "%VC%" x64_x86 >nul
@cl /nologo /O2 /GS- /I "%~dp0." "%~dp0..\data\vmp311\vmp_target.c" /Fe"%~dp0..\data\native\vmp_target_plain32.exe" /Fo"%TEMP%\\" /link /DYNAMICBASE
@del "%~dp0..\data\native\*.exp" "%~dp0..\data\native\*.lib" 2>nul
