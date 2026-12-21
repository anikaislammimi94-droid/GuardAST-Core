# 🛡️ GuardAST-Core: Real-Time Static & Runtime Security Engine

![C++17](https://shields.io)
![Platform](https://shields.io)
![License](https://shields.io)

**GuardAST-Core** is a lightweight (<25MB RAM), zero-dependency, cross-platform cybersecurity and static code analysis engine built in C++17. It combines **Multi-Language AST Taint Analysis**, **Kernel/OS Anti-Debugging**, **Live Host Intrusion Telemetry**, and a **Real-Time Interactive Web Dashboard** into a single native binary.


## 🌐 Live Interactive Cloud Demo
* **Live HTTPS Dashboard:** [https://guardast-core.onrender.com/](https://guardast-core.onrender.com/)
* **Demo Access Token:** `GAST-Mimi2026` *(Set via `GUARD_TOKEN` env var)*

---

## 📸 Live Threat Dashboard Preview

![GuardAST-Core Live Dashboard](dashboard.png)

---

## ✨ Key Features

### 1. 🔒 Self-Protection & Anti-Reverse Engineering (`CustomGuard`)
* **Multi-Vector Anti-Debugging:** Utilizes direct Linux kernel syscalls (`SYS_ptrace`), `/proc/self/status` (`TracerPid`), and Windows APIs (`IsDebuggerPresent`, `NtQueryInformationProcess`, Hardware Debug Registers `DR0–DR3`).
* **Hardware Timing Drift (`RDTSC`):** Detects single-stepping and debugger breakpoints via CPU cycle delta measurements.
* **Background Heartbeat Watchdog:** Continuously verifies in-memory code integrity (FNV-1a hash) and prevents thread suspension attacks.

### 2. 🔍 Multi-Language Streaming AST Auditor (`StreamParser`)
* Parses **C/C++, Python, and Node.js (JavaScript/TypeScript)** codebases using **Tree-sitter** with single-buffer memory management.
* **OWASP Top 10 & Taint Tracking:** Detects **SQL Injection**, **Command Injection / RCE**, **Path Traversal**, **Early-Return Memory Leaks**, and **High-Entropy Hardcoded Secrets/API Keys**.

### 3. 🧠 Heuristic Risk & Live Host Radar (`ThreatMatrix`)
* **Mathematical Risk Scoring:** Evaluates every function (`0–100`) based on inter-procedural loop depth (\(O(N^k)\)), unfreed resources, cyclomatic complexity, and AI-comment bloat.
* **Live Process & Socket Correlation:** Maps `/proc/[pid]/fd` socket inodes (Linux) and Win32 TCP tables (Windows) to identify active external IP connections and `RWX` memory injections with exact **PIDs and Process Names**.

### 4. 🌐 Live Web Threat Dashboard (`LiveWebServer` & `PhysicsSVG`)
* Built-in native C++ HTTP server (`http://127.0.0.1:8080`) featuring real-time 3-second polling, severity filtering, interactive plain-language vulnerability popups, and an offline vector report (`report.svg`).

---

## 🏗️ Architecture Pipeline

```text
[Target Codebase + Live OS] 
       │
       ▼
┌─────────────────────┐
│  1. CustomGuard     │ ──► Anti-Debug (ptrace/Win32), RDTSC, Heartbeat Watchdog
└─────────────────────┘
       │
       ▼
┌─────────────────────┐
│  2. StreamParser    │ ──► Multi-Language Tree-sitter AST (C++, Python, JS)
└─────────────────────┘
       │
       ▼
┌─────────────────────┐
│  3. ThreatMatrix    │ ──► Taint Analysis + Risk Math + Live Socket/PID Radar
└─────────────────────┘
       │
       ▼
┌─────────────────────┐
│  4. LiveWebServer   │ ──► Real-Time Web UI (:8080) & Plain-Language Report
└─────────────────────┘
```

---

## 🚀 Quick Start (Linux)

### 1. Clone & Setup Dependencies
```bash
git clone https://github.com
cd GuardAST-Core

git clone --depth 1 https://github.comtree-sitter.git external/tree-sitter
git clone --depth 1 https://github.comtree-sitter.git external/tree-sitter-cpp.git external/tree-sitter-cpp
git clone --depth 1 https://github.comtree-sitter.git external/tree-sitter-python.git external/tree-sitter-python
git clone --depth 1 https://github.comtree-sitter.git external/tree-sitter-javascript.git external/tree-sitter-javascript
```

### 2. Build & Launch Live Dashboard
```bash
make run
```
Once running, the interactive dashboard automatically opens at **`http://127.0.0.1:8080`**.

---

## ⚠️ Known Limitations & Future Scope
* Complex C++ preprocessor macros (`#define`) and heavy template metaprogramming are skipped in compiler-free mode.
* Future updates will add support for Java, Go, and Rust grammars along with automated patch suggestions.
