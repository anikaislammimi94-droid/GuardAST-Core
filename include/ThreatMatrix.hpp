#pragma once

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include "StreamParser.hpp"

#if defined(_WIN32) || defined(_WIN64)
    #define TM_WINDOWS
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
    #include <tlhelp32.h>
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <iphlpapi.h>
    #pragma comment(lib, "iphlpapi.lib")
    #pragma comment(lib, "ws2_32.lib")
#elif defined(__linux__)
    #define TM_LINUX
    #include <filesystem>
    #include <unistd.h>
    #include <limits.h>
    #include <arpa/inet.h>
#endif

struct FunctionRiskReport {
    std::string name;
    std::string file_path;
    int start_line = 0;
    int total_loop_depth = 0;
    int complexity = 1;
    int unfreed_ptrs = 0;
    int risk_score = 0;
    std::string status = "SAFE";
    std::vector<std::string> reasons;
};

struct IntrusionAlert {
    int pid = 0;
    std::string process_name;
    std::string threat_type;
    std::string attacker_ip;
    int remote_port = 0;
};

class ThreatMatrix {
private:
    int computeCumulativeLoopDepth(const std::string& fn_name,
                                   const std::unordered_map<std::string, FunctionNode>& graph,
                                   std::unordered_set<std::string>& visited) {
        auto it = graph.find(fn_name);
        if (it == graph.end() || visited.count(fn_name)) return 0;

        visited.insert(fn_name);
        int max_child_depth = 0;
        for (const auto& callee : it->second.called_functions) {
            if (graph.count(callee)) {
                int child_depth = computeCumulativeLoopDepth(callee, graph, visited);
                max_child_depth = std::max(max_child_depth, child_depth);
            }
        }
        visited.erase(fn_name);
        return it->second.max_loop_depth + max_child_depth;
    }

    bool isLoopbackOrZero(const std::string& ip) {
        return ip.empty() || ip == "0.0.0.0" || ip.rfind("127.", 0) == 0 || ip == "::1";
    }

    bool isTrustedDesktopProcess(const std::string& proc_name) {
        return proc_name == "code" || proc_name == "chrome" || proc_name == "firefox" || 
               proc_name == "node" || proc_name == "gwenview" ||
               proc_name.find("plasma") != std::string::npos || 
               proc_name.find("kded") != std::string::npos || 
               proc_name.find("ksecretd") != std::string::npos || 
               proc_name.find("ksmserver") != std::string::npos || 
               proc_name.find("xdg-") != std::string::npos || 
               proc_name.find("kactivity") != std::string::npos;
    }

public:
    // Track A: স্ট্যাটিক কোড ও AI-ব্লোট ম্যাথ ইঞ্জিন
    std::vector<FunctionRiskReport> evaluateStaticCode(const std::unordered_map<std::string, FunctionNode>& graph) {
        std::vector<FunctionRiskReport> reports;

        for (const auto& [name, fn] : graph) {
            FunctionRiskReport rep;
            rep.name = name;
            rep.file_path = fn.file_path;
            rep.start_line = fn.start_line;
            rep.complexity = fn.cyclomatic_complexity;
            rep.unfreed_ptrs = fn.unfreed_pointers;

            std::unordered_set<std::string> visited;
            rep.total_loop_depth = computeCumulativeLoopDepth(name, graph, visited);

            double comment_ratio = (fn.code_lines > 0) ? (static_cast<double>(fn.comment_lines) / fn.code_lines) : 0.0;
            int ai_bloat_score = (comment_ratio > 0.45 && fn.code_lines > 10) ? static_cast<int>(comment_ratio * 25.0) : 0;

            int backend_vuln = (fn.has_sql_injection || fn.has_command_injection || fn.has_path_traversal || fn.has_hardcoded_secret) ? 85 : (fn.has_weak_crypto ? 45 : 0);
            int raw_score = backend_vuln + (rep.total_loop_depth * 20) +
                            (rep.unfreed_ptrs * 40) +
                            (rep.complexity * 2) +
                            ai_bloat_score;

            if (fn.has_early_return_leak) {
                raw_score += 35;
                rep.reasons.push_back("Early-Return Memory Leak");
            }
            if (rep.unfreed_ptrs > 0) {
                rep.reasons.push_back("Unfreed Pointer / Risky Call (" + std::to_string(rep.unfreed_ptrs) + ")");
            }
            if (rep.total_loop_depth >= 2) {
                rep.reasons.push_back("O(N^" + std::to_string(rep.total_loop_depth) + ") Loop Complexity");
            }
            if (ai_bloat_score > 0) {
                rep.reasons.push_back("High AI-Comment Bloat");
            }

            rep.risk_score = std::min(100, raw_score);
            if (rep.risk_score >= 65) rep.status = "CRITICAL";
            else if (rep.risk_score >= 30) rep.status = "WARNING";
            else rep.status = "SAFE";

            reports.push_back(rep);
        }

        std::sort(reports.begin(), reports.end(), [](const auto& a, const auto& b) {
            return a.risk_score > b.risk_score;
        });

        return reports;
    }

    // Track B: Socket Inode-to-PID ম্যাপসহ লাইভ হ্যাকার ডিটেক্টর
    std::vector<IntrusionAlert> scanRuntimeIntrusion() {
        std::vector<IntrusionAlert> alerts;

    #ifdef TM_LINUX
        namespace fs = std::filesystem;
        // সকেট ইনোড থেকে (PID, ProcessName) খুঁজে বের করার ম্যাপ
        std::unordered_map<std::string, std::pair<int, std::string>> inode_to_proc;

        std::error_code ec;
        for (const auto& entry : fs::directory_iterator("/proc", ec)) {
            if (!entry.is_directory(ec)) continue;
            std::string pid_str = entry.path().filename().string();
            if (!std::all_of(pid_str.begin(), pid_str.end(), ::isdigit)) continue;

            int pid = std::stoi(pid_str);
            std::string proc_name = "unknown";
            std::ifstream comm_file(entry.path().string() + "/comm");
            if (comm_file.is_open()) std::getline(comm_file, proc_name);

            // ১. প্রসেসের ফাইল ডেসক্রিপ্টর (/proc/[pid]/fd) থেকে সকেট ইনোড ম্যাপিং তৈরি
            std::string fd_dir = entry.path().string() + "/fd";
            for (const auto& fd_entry : fs::directory_iterator(fd_dir, ec)) {
                char link_target[PATH_MAX];
                ssize_t len = readlink(fd_entry.path().c_str(), link_target, sizeof(link_target) - 1);
                if (len > 0) {
                    link_target[len] = '\0';
                    std::string target_str(link_target);
                    // ফরম্যাট: socket:[123456]
                    if (target_str.rfind("socket:[", 0) == 0 && target_str.back() == ']') {
                        std::string inode = target_str.substr(8, target_str.size() - 9);
                        inode_to_proc[inode] = {pid, proc_name};
                    }
                }
            }

            // ২. RWX মেমোরি ইনজেকশন স্ক্যান (বিশ্বস্ত ডেস্কটপ অ্যাপ বাদে)
            if (!isTrustedDesktopProcess(proc_name)) {
                std::ifstream maps_file(entry.path().string() + "/maps");
                std::string line;
                while (std::getline(maps_file, line)) {
                    if (line.find("rwxp") != std::string::npos && line.find("[vdso]") == std::string::npos) {
                        alerts.push_back({pid, proc_name, "RWX_SHELLCODE_MEMORY", "LOCAL_MEM", 0});
                        break;
                    }
                }
            }
        }

        // ৩. /proc/net/tcp ও /proc/net/tcp6 থেকে অ্যাক্টিভ কানেকশন ও আসল প্রসেসের নাম বের করা
        const char* tcp_files[] = {"/proc/net/tcp", "/proc/net/tcp6"};
        for (const char* net_file : tcp_files) {
            std::ifstream tcp_file(net_file);
            std::string tcp_line;
            std::getline(tcp_file, tcp_line); // হেডার স্কিপ

            while (std::getline(tcp_file, tcp_line)) {
                std::istringstream iss(tcp_line);
                std::string sl, local_addr, rem_addr, st, tx_rx, tr_tm, retrnsmt, uid, timeout, inode;
                if (!(iss >> sl >> local_addr >> rem_addr >> st >> tx_rx >> tr_tm >> retrnsmt >> uid >> timeout >> inode)) continue;

                // st == "01" মানে ESTABLISHED কানেকশন
                if (st == "01") {
                    size_t colon = rem_addr.find(':');
                    if (colon != std::string::npos) {
                        std::string ip_hex_str = rem_addr.substr(0, colon);
                        int port = static_cast<int>(std::stoul(rem_addr.substr(colon + 1), nullptr, 16));
                        std::string ip_str = "IPv6_External";

                        if (ip_hex_str.length() == 8) {
                            uint32_t ip_hex = static_cast<uint32_t>(std::stoul(ip_hex_str, nullptr, 16));
                            struct in_addr addr;
                            addr.s_addr = ip_hex;
                            ip_str = inet_ntoa(addr);
                        } else if (ip_hex_str == "00000000000000000000000001000000") {
                            ip_str = "::1";
                        }

                        if (!isLoopbackOrZero(ip_str)) {
                            int owner_pid = 0;
                            std::string owner_name = "system_or_root_proc";
                            if (inode_to_proc.count(inode)) {
                                owner_pid = inode_to_proc[inode].first;
                                owner_name = inode_to_proc[inode].second;
                            }
                            alerts.push_back({owner_pid, owner_name, "OUTBOUND_TCP_CONNECTION", ip_str, port});
                        }
                    }
                }
            }
        }

    #elif defined(TM_WINDOWS)
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe{};
            pe.dwSize = sizeof(pe);
            if (Process32First(hSnap, &pe)) {
                do {


                    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
                    if (hProc) {
                        MEMORY_BASIC_INFORMATION mbi{};
                        unsigned char* addr = nullptr;
                        while (VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi))) {
                            if (mbi.State == MEM_COMMIT && mbi.Protect == PAGE_EXECUTE_READWRITE && mbi.Type == MEM_PRIVATE) {
                                alerts.push_back({static_cast<int>(pe.th32ProcessID), pe.szExeFile, "RWX_MEMORY_INJECTION", "LOCAL_MEM", 0});
                                break;
                            }
                            addr += mbi.RegionSize;
                        }
                        CloseHandle(hProc);
                    }
                } while (Process32Next(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }
    #endif

        return alerts;
    }
};
