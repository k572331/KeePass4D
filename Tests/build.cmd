@echo off
rem Usage: build.cmd <ProjectName>   (builds Tests\<ProjectName>.dpr as Win64 console app)
call "C:\Program Files (x86)\Embarcadero\Studio\37.0\bin\rsvars.bat"
cd /d "%~dp0"
if not exist out mkdir out
dcc64 -Q -B -$O+ -NSSystem;Winapi;Vcl;Xml;Data -Eout -NUout %1.dpr
