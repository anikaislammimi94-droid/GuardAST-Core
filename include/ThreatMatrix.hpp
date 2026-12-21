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
#elif defined(__linux__)
    #define TM_LINUX
    #include <filesystem>
    #include <unistd.h>
    #include <limits.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <signal.h>
#endif

struct FunctionRiskReport {
    std::string unique_id, name, file_path, status = "SAFE";
    int start_line = 0, total_loop_depth = 0, complexity = 1, unfreed_ptrs = 0, risk_score = 0;
    std::vector<std::string> reasons;
};

struct IntrusionAlert {
    int pid = 0;
    std::string process_name, threat_type, attacker_ip; int remote_port = 0;
};

class ThreatMatrix {
    int computeCumulativeLoopDepth(const std::string& fn, const std::unordered_map<std::string, FunctionNode>& g, std::unordered_set<std::string>& vis) {
        auto it = g.find(fn);
        if (it == g.end() || vis.count(fn)) return 0;
        vis.insert(fn);
        int m = 0;
        for (const auto& c : it->second.called_functions) if (g.count(c)) m = std::max(m, computeCumulativeLoopDepth(c, g, vis));
        vis.erase(fn);
        return it->second.max_loop_depth + m;
    }
    std::string resolveDomainSafe(const std::string& ip) {
        struct sockaddr_in sa{}; sa.sin_family = AF_INET;
        if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) return ip;
        char host[NI_MAXHOST];
        if (getnameinfo((struct sockaddr*)&sa, sizeof(sa), host, sizeof(host), nullptr, 0, NI_NAMEREQD) == 0)
            return ip + " (" + std::string(host) + ")";
        return ip;
    }
    bool isLoopbackOrZero(const std::string& ip) { return ip.empty() || ip == "0.0.0.0" || ip.rfind("127.", 0) == 0 || ip == "::1"; }
    bool isTrustedDesktop(const std::string& p) {
        return p == "code" || p == "chrome" || p == "firefox" || p == "node" || p == "gwenview" ||
               p.find("plasma") != std::string::npos || p.find("kded") != std::string::npos || p.find("xdg-") != std::string::npos;
    }
    bool isDangerousSpawn(const std::string& parent, const std::string& child) {
        bool app = (parent.find("chrome") != std::string::npos || parent.find("firefox") != std::string::npos ||
                    parent.find("java") != std::string::npos || parent.find("node") != std::string::npos || parent.find("evince") != std::string::npos);
        bool sh = (child == "sh" || child == "bash" || child == "nc" || child == "ncat" || child == "curl" || child == "wget");
        return app && sh;
    }
public:
    std::vector<FunctionRiskReport> evaluateStaticCode(const std::unordered_map<std::string, FunctionNode>& graph) {
        std::vector<FunctionRiskReport> reports;
        for (const auto& [name, fn] : graph) {
            FunctionRiskReport rep;
            rep.unique_id = name; rep.name = fn.name; rep.file_path = fn.file_path; rep.start_line = fn.start_line;
            rep.complexity = fn.cyclomatic_complexity; rep.unfreed_ptrs = fn.unfreed_pointers;
            std::unordered_set<std::string> vis;
            rep.total_loop_depth = computeCumulativeLoopDepth(name, graph, vis);
            double cr = (fn.code_lines > 0) ? ((double)fn.comment_lines / fn.code_lines) : 0.0;
            int ai = (cr > 0.45 && fn.code_lines > 10) ? (int)(cr * 25.0) : 0;
            int bv = (fn.has_sql_injection || fn.has_command_injection || fn.has_path_traversal ||
                      fn.has_hardcoded_secret || fn.has_float_money_bug || fn.has_pii_log_leak ||
                      fn.has_race_condition) ? 85 : (fn.has_weak_crypto ? 45 : 0);
            int raw = bv + (rep.total_loop_depth * 20) + (rep.unfreed_ptrs * 40) + (rep.complexity * 2) + ai + (fn.has_early_return_leak ? 35 : 0);
            rep.risk_score = std::min(100, raw);
            rep.status = (rep.risk_score >= 65) ? "CRITICAL" : (rep.risk_score >= 30 ? "WARNING" : "SAFE");
            reports.push_back(rep);
        }
        std::sort(reports.begin(), reports.end(), [](const auto& a, const auto& b) { return a.risk_score > b.risk_score; });
        return reports;
    }

    std::vector<IntrusionAlert> scanRuntimeIntrusion(bool active_defend = false) {
        std::vector<IntrusionAlert> alerts;
    #ifdef TM_LINUX
        namespace fs = std::filesystem;
        std::unordered_map<std::string, std::pair<int, std::string>> inode_map;
        std::unordered_map<int, std::string> pid_name;
        std::vector<std::pair<int, int>> ppids;
        std::error_code ec;

        for (const auto& entry : fs::directory_iterator("/proc", ec)) {
            if (!entry.is_directory(ec)) continue;
            std::string ps = entry.path().filename().string();
            if (!std::all_of(ps.begin(), ps.end(), ::isdigit)) continue;
            int pid = std::stoi(ps);
            std::string pname = "unknown";
            std::ifstream cf(entry.path().string() + "/comm");
            if (cf.is_open()) std::getline(cf, pname);
            pid_name[pid] = pname;

            std::ifstream sf(entry.path().string() + "/stat");
            std::string sline;
            if (std::getline(sf, sline)) {
                size_t cp = sline.rfind(')');
                if (cp != std::string::npos && cp + 4 < sline.size()) {
                    std::istringstream ss(sline.substr(cp + 2));
                    char st; int ppid = 0;
                    if (ss >> st >> ppid) ppids.push_back({pid, ppid});
                }
            }
            for (const auto& fd : fs::directory_iterator(entry.path().string() + "/fd", ec)) {
                char buf[PATH_MAX];
                ssize_t len = readlink(fd.path().c_str(), buf, sizeof(buf) - 1);
                if (len > 0) {
                    buf[len] = '\0';
                    std::string ts(buf);
                    if (ts.rfind("socket:[", 0) == 0 && ts.back() == ']') inode_map[ts.substr(8, ts.size() - 9)] = {pid, pname};
                }
            }
            if (!isTrustedDesktop(pname)) {
                std::ifstream mf(entry.path().string() + "/maps");
                std::string ml;
                while (std::getline(mf, ml)) {
                    if (ml.find("rwxp") != std::string::npos && ml.find("[vdso]") == std::string::npos) {
                        alerts.push_back({pid, pname, "RWX_SHELLCODE", "LOCAL_MEM", 0}); break;
                    }
                }
            }
        }
        for (const auto& [cpid, ppid] : ppids) {
            if (pid_name.count(ppid) && pid_name.count(cpid) && isDangerousSpawn(pid_name[ppid], pid_name[cpid])) {
                std::string act = "1CLICK_EXPLOIT_SPAWN"; if (active_defend && cpid > 100) { kill(cpid, SIGKILL); act = "1CLICK_BLOCKED_KILLED"; } alerts.push_back({cpid, pid_name[ppid] + " -> " + pid_name[cpid], act, "PPID:" + std::to_string(ppid), 0});
            }
        }
        for (const char* nf : {"/proc/net/tcp", "/proc/net/tcp6"}) {
            std::ifstream tf(nf); std::string tl; std::getline(tf, tl);
            while (std::getline(tf, tl)) {
                std::istringstream iss(tl);
                std::string sl, la, ra, st, tx, tr, ret, uid, to, inode;
                if (!(iss >> sl >> la >> ra >> st >> tx >> tr >> ret >> uid >> to >> inode)) continue;
                if (st == "01") {
                    size_t col = ra.find(':');
                    if (col != std::string::npos) {
                        std::string hex = ra.substr(0, col);
                        int port = (int)std::stoul(ra.substr(col + 1), nullptr, 16);
                        std::string ip = "IPv6_External";
                        if (hex.length() == 8) {
                            struct in_addr a; a.s_addr = (uint32_t)std::stoul(hex, nullptr, 16); ip = inet_ntoa(a);
                        } else if (hex == "00000000000000000000000001000000") ip = "::1";
                        if (!isLoopbackOrZero(ip)) {
                            int opid = inode_map.count(inode) ? inode_map[inode].first : 0;
                            std::string oname = inode_map.count(inode) ? inode_map[inode].second : "system_proc";
                            alerts.push_back({opid, oname, "OUTBOUND_TCP", resolveDomainSafe(ip), port});
                        }
                    }
                }
            }
        }
    #elif defined(TM_WINDOWS)
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
            if (Process32First(hSnap, &pe)) {
                do {
                    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
                    if (hProc) {
                        MEMORY_BASIC_INFORMATION mbi{}; unsigned char* addr = nullptr;
                        while (VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi))) {
                            if (mbi.State == MEM_COMMIT && mbi.Protect == PAGE_EXECUTE_READWRITE && mbi.Type == MEM_PRIVATE) {
                                alerts.push_back({(int)pe.th32ProcessID, pe.szExeFile, "RWX_MEMORY", "LOCAL_MEM", 0}); break;
                            }
                            addr += mbi.RegionSize;
                        }
                        CloseHandle(hProc);
                    }
                } while (Process32Next(hSnap, &pe));
            }
            CloseHandle(hSnap);
        }
    #elif defined(__APPLE__)
        // macOS Cross-Platform Safe Telemetry Mode
        alerts.push_back({getpid(), "macOS-GuardAST", "SANDBOX_ACTIVE", "127.0.0.1", 0});
    #endif
        return alerts;
    }
};
