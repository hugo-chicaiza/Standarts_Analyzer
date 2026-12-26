@echo off
rem Abre Claude Code en la carpeta actual con el kit DevSecOps cargado (sin instalarlo) y los escaneres en el PATH.
rem Uso: cd <proyecto>  y luego  ...\KIT_DevSecOps\dso.cmd   (acepta los mismos argumentos que claude)
set "KIT=%~dp0devsecops"
set "PATH=%~dp0.tools\Scripts;%PATH%"
claude --plugin-dir "%KIT%" %*
