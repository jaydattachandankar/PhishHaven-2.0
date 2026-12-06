@echo off
title PhishHaven 2.0 Launcher
echo ===================================================
echo           Starting PhishHaven 2.0
echo ===================================================
echo [1/2] Starting FastAPI Backend on port 8000...
start "PhishHaven-Backend" cmd /k "cd /d C:\Rohit\Mini_Project\backend && C:\Users\rohit\python311\python.exe app\main.py"

echo [2/2] Starting React Vite Frontend on port 3000...
start "PhishHaven-Frontend" cmd /k "cd /d C:\Rohit\Mini_Project\frontend && C:\Rohit\nodejs\npm.cmd run dev"

echo.
echo Waiting for servers to initialize...
timeout /t 4 /nobreak >nul

echo Opening browser...
start http://localhost:3000

echo ===================================================
echo PhishHaven 2.0 is now live!
echo Frontend:      http://localhost:3000
echo Backend API:   http://localhost:8000
echo API Docs:      http://localhost:8000/docs
echo ===================================================
pause
