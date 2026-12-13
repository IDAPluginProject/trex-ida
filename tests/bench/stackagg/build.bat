@echo off
rem Build the stack-aggregate benchmark corpus.
rem
rem Every case in cases\ is compiled twice:
rem   build\<case>_od.exe   /Od /Zi   - unoptimized, locals stay in the frame
rem   build\<case>_o2.exe   /O2 /Zi /Oy-  - optimized, frame pointer kept so the
rem                                        stack offsets stay trackable
rem
rem Flags (per binary, also recorded in README.md):
rem   /nologo /std:c++20 /EHsc /GS- /MD /W3 /Zi /DEBUG
rem   /GS-   no stack cookies, so the frame has no __security_cookie slot
rem   /MD    dynamic CRT: keeps the exe (and therefore the IDA analysis) small
rem   /Zi    debug info in the PDB; the linker gets /DEBUG so the exe carries the
rem           PDB reference and IDA's PDB plugin can validate it
rem   /INCREMENTAL:NO
rem           no incremental linking: an incremental link emits a jump stub for
rem           every exported function, which would hide the real frame
rem   /Oy-   (O2 only) keep the frame pointer, so stack offsets remain usable
rem
rem The matching .pdb is left next to every .exe: IDA's PDB plugin looks for it
rem there when the ground truth is dumped.

setlocal
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0"

if not exist build mkdir build || exit /b 1
if not exist build\obj mkdir build\obj || exit /b 1

set COMMON=/nologo /std:c++20 /EHsc /GS- /MD /W3 /Zi /LD
set O2COMMON=/nologo /std:c++20 /EHsc /GS- /MD /W3 /Zi /O2 /Oy-

rem Cases that are also built with /O2. /O2 drops most local variable symbols from
rem the PDB, so their ground truth is expected to be partial - that is the point of
rem having them.
set O2CASES=struct_mixed_padding struct_nested struct_array_member array_of_structs plain_array_fills union_overlap bitfield_struct packed_struct linked_nodes negative_controls

rem ---- /Od builds (every case) ----
for %%C in (struct_mixed_padding struct_nested struct_array_member array_of_structs plain_array_fills array_of_arrays union_overlap bitfield_struct packed_struct linked_nodes stl_vector_string stl_map_shared stl_optional_variant stl_array_function negative_controls bulk_copy_init) do (
  cl %COMMON% /Od /Fo:build\obj\%%C_od.obj /Fd:build\%%C_od.pdb /Fe:build\%%C_od.exe cases\%%C.cpp /link /DEBUG /INCREMENTAL:NO || exit /b 1
)

rem ---- /O2 builds ----
for %%C in (%O2CASES%) do (
  cl %O2COMMON% /Fo:build\obj\%%C_o2.obj /Fd:build\%%C_o2.pdb /Fe:build\%%C_o2.exe cases\%%C.cpp /link /DEBUG /INCREMENTAL:NO || exit /b 1
)

del /q build\obj\*.obj 2>nul
del /q build\*.ilk build\*.lib build\*.exp 2>nul

rem ---- sanity check: every exe must have its pdb next to it ----
for %%F in (build\*.exe) do (
  if not exist "%%~dpF%%~nF.pdb" echo ERROR: missing pdb for %%F & exit /b 1
)

echo built %~dp0build\*.exe
endlocal
