# 🛡️ GuardAST-Core: Cloud SAST & Runtime Cyber Defense Engine

A lightweight (<25MB RAM), single-binary C++17 security auditor combining multi-language AST vulnerability scanning, FinTech compliance rules, anti-debugging self-protection, and real-time network telemetry.

## 🌐 Live Cloud Application
* **Live HTTPS Dashboard:** [https://guardast-core.onrender.com/](https://guardast-core.onrender.com/)
* **Access Modes:** Click **Enter Live Guest Demo** (instant access) or unlock Admin Mode with token `Mimi1050`.

## ✨ Core Capabilities
1. **Multi-Language & Database AST Auditor (`StreamParser`):** Scans **C/C++, Python, Node.js (JS/TS), Java, C#, Go, and SQL scripts** for SQL Injection (dynamic queries, f-strings), Command Execution, Memory Leaks, and High-Entropy Secrets.
2. **FinTech & PCI-DSS Security Guard:** Detects floating-point currency bugs (`float`/`double`), plaintext PIN/CVV/NID logging, and missing locks in fund transfers (Double-Spending Race Conditions).
3. **Anti-Hacker & Stealth Shield (`CustomGuard`):** Protects against reverse engineering via `SYS_ptrace`, `RDTSC` timing drift, FNV-1a heartbeat watchdogs, and browser DevTools/WebDriver traps.
4. **Live IP/Port Radar & Phishing Checker (`ThreatMatrix` & `LiveWebServer`):** Correlates `/proc` socket inodes with active PIDs, tracks visitor device telemetry, and validates banking HTTPS URLs.

## 🚀 Quick Start (Local Build)
```bash
git clone https://github.com
cd GuardAST-Core && bash setup.sh && make
./build/my_tool . --defend
```
