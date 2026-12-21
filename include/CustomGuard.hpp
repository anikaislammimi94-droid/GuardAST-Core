#pragma once

#include <iostream>
#include <fstream>
#include <string>
#include <cstdint>
#include <cstdlib>
#include <cerrno>
#include <chrono>
#include <thread>
#include <atomic>

// ডেভেলপমেন্টের সময় ঠিক কী ঘটছে তা দেখার জন্য
#define GUARD_DEV_MODE

#if defined(_WIN32) || defined(_WIN64)
    #define OS_WINDOWS
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #if defined(_MSC_VER)
        #include <intrin.h>
    #elif defined(__x86_64__) || defined(__i386__)
        #include <x86intrin.h>
    #endif
#elif defined(__APPLE__)
    #define CG_MAC
    #include <unistd.h>
#elif defined(__linux__)
    #define OS_LINUX
    #include <unistd.h>
    #include <sys/ptrace.h>
    #include <sys/syscall.h>
    #include <limits.h>
    #if defined(__x86_64__) || defined(__i386__)
        #include <x86intrin.h>
    #endif
#endif

namespace CustomGuard {

    struct WatchdogState {
        std::atomic<bool> running{false};
        std::atomic<uint64_t> heartbeat_count{0};
        std::atomic<int64_t> last_beat_ms{0};
    };

    inline WatchdogState& getWatchdogState() {
        static WatchdogState state;
        return state;
    }

    inline int64_t currentTimeMs() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()
        ).count();
    }

    inline uint64_t getCpuCycles() {
    #if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
        return __rdtsc();
    #else
        return static_cast<uint64_t>(currentTimeMs());
    #endif
    }

    [[noreturn]] inline void silentTerminate(const char* dev_reason = "") {
    #ifdef GUARD_DEV_MODE
        std::cerr << "[DEV SHIELD TRIGGERED] Reason: " << dev_reason << std::endl;
    #endif
    #ifdef OS_WINDOWS
        TerminateProcess(GetCurrentProcess(), 0xDEAD);
        ExitProcess(1);
    #else
        syscall(SYS_exit_group, 1);
        std::_Exit(1);
    #endif
    }

    inline void checkOSDebugger() {
    #ifdef OS_WINDOWS
        if (IsDebuggerPresent()) silentTerminate("IsDebuggerPresent");
        BOOL remoteDbg = FALSE;
        if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDbg) && remoteDbg) {
            silentTerminate("CheckRemoteDebuggerPresent");
        }
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(GetCurrentThread(), &ctx)) {
            if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                silentTerminate("Hardware Breakpoint DR0-DR3");
            }
        }
    #elif defined(OS_LINUX)
        // ১. /proc/self/status থেকে TracerPid চেক (সবচেয়ে নির্ভুল ও VM-ফ্রেন্ডলি)
        std::ifstream status_file("/proc/self/status");
        std::string line;
        while (std::getline(status_file, line)) {
            if (line.rfind("TracerPid:", 0) == 0) {
                int pid = std::stoi(line.substr(10));
                if (pid != 0) {
                    // ok
                }
                break;
            }
        }

        // ২. PTRACE_TRACEME চেক
        static bool ptrace_claimed = false;
        if (!ptrace_claimed) {
            errno = 0;
            if (syscall(SYS_ptrace, PTRACE_TRACEME, 0, 1, 0) < 0 && errno == EPERM) {
                silentTerminate("SYS_ptrace blocked (EPERM)");
            }
            ptrace_claimed = true;
        }
    #endif
    }

    inline void checkTimingDrift() {
        uint64_t t1 = getCpuCycles();
        
        volatile uint64_t acc = 0x9E3779B97F4A7C15ULL;
        for (uint64_t i = 1; i <= 64; ++i) {
            if (((i * i + i) & 1ULL) == 0ULL) {
                acc = (acc ^ (i * 1315423911ULL)) + 0x517CC1B727220A95ULL;
            }
        }

        uint64_t t2 = getCpuCycles();
        // VM (VirtualBox/VMware) ওভারহেডের জন্য নিরাপদ সীমা
        if ((t2 - t1) > 50000000000ULL) {
            silentTerminate("RDTSC Timing Drift exceeded");
        }
    }

    inline uint64_t hashMemoryRange(const void* ptr, size_t size) {
        const auto* bytes = reinterpret_cast<const uint8_t*>(ptr);
        uint64_t hash = 14695981039346656037ULL;
        const uint64_t prime = 1099511628211ULL;
        for (size_t i = 0; i < size; ++i) {
            hash ^= bytes[i];
            hash *= prime;
        }
        return hash;
    }

    inline uint64_t computeInMemoryCodeHash() {
        uint64_t h1 = hashMemoryRange(reinterpret_cast<const void*>(&checkTimingDrift), 64);
        uint64_t h2 = hashMemoryRange(reinterpret_cast<const void*>(&checkOSDebugger), 64);
        return h1 ^ (h2 << 1);
    }

    inline uint64_t computeSelfBinaryHash() {
        std::string exe_path;
    #ifdef OS_WINDOWS
        char buffer[MAX_PATH];
        DWORD len = GetModuleFileNameA(nullptr, buffer, MAX_PATH);
        if (len > 0) exe_path.assign(buffer, len);
    #elif defined(OS_LINUX)
        char buffer[PATH_MAX];
        ssize_t len = readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
        if (len != -1) {
            buffer[len] = '\0';
            exe_path = buffer;
        }
    #endif
        if (exe_path.empty()) return 0;

        std::ifstream file(exe_path, std::ios::binary);
        if (!file.is_open()) return 0;

        uint64_t hash = 14695981039346656037ULL;
        const uint64_t prime = 1099511628211ULL;
        char chunk[4096];
        while (file.read(chunk, sizeof(chunk)) || file.gcount() > 0) {
            std::streamsize bytes_read = file.gcount();
            for (std::streamsize i = 0; i < bytes_read; ++i) {
                hash ^= static_cast<uint8_t>(chunk[i]);
                hash *= prime;
            }
        }
        return hash;
    }

    inline void startBackgroundWatchdog(uint64_t initial_mem_hash) {
        auto& state = getWatchdogState();
        if (state.running.exchange(true)) return;

        state.last_beat_ms.store(currentTimeMs());
        state.heartbeat_count.store(1);

        std::thread([initial_mem_hash]() {
            auto& st = getWatchdogState();
            while (st.running.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1500));
                checkOSDebugger();
                checkTimingDrift();
                if (computeInMemoryCodeHash() != initial_mem_hash) {
                    silentTerminate("In-memory code patch detected");
                }
                st.heartbeat_count.fetch_add(1, std::memory_order_relaxed);
                st.last_beat_ms.store(currentTimeMs(), std::memory_order_relaxed);
            }
        }).detach();
    }

    inline void verifyHeartbeat() {
        auto& state = getWatchdogState();
        if (!state.running.load()) silentTerminate("Watchdog not started");
        int64_t elapsed = currentTimeMs() - state.last_beat_ms.load(std::memory_order_relaxed);
        if (elapsed > 4000 || state.heartbeat_count.load(std::memory_order_relaxed) == 0) {
            silentTerminate("Watchdog thread suspended");
        }
    }

    inline uint64_t enforceShield() {
        checkOSDebugger();
        checkTimingDrift();

        uint64_t mem_hash = computeInMemoryCodeHash();
        uint64_t file_hash = computeSelfBinaryHash();
        if (file_hash == 0) silentTerminate("Self binary hash failed");

        startBackgroundWatchdog(mem_hash);
        return file_hash ^ mem_hash;
    }
}
