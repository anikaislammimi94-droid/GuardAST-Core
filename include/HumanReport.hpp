#pragma once
#include <fstream>
#include <string>
#include <vector>
#include <unordered_map>
#include "StreamParser.hpp"
#include "ThreatMatrix.hpp"

class HumanReport {
    void printCategory(std::ofstream& out, const std::string& title, const std::string& target_status,
                       const std::unordered_map<std::string, FunctionNode>& call_graph,
                       const std::vector<FunctionRiskReport>& reports) {
        out << title << "\n";
        out << "--------------------------------------------------------------------\n";
        int serial = 1;
        for (const auto& r : reports) {
            if (r.status != target_status) continue;
            auto fn_it = call_graph.find(r.name);
            std::string lang = (fn_it != call_graph.end()) ? fn_it->second.language : "Unknown";
            std::string extra = (fn_it != call_graph.end()) ? fn_it->second.vuln_details : "";

            out << "  " << serial++ << ". " << r.name << " [" << lang << "] (Score: " << r.risk_score << "/100)\n";
            out << "     Location : " << r.file_path << " : Line " << r.start_line << "\n";
            out << "     Details  : ";
            if (r.status == "SAFE") {
                out << "Clean & optimized. No vulnerabilities found.\n\n";
                continue;
            }
            if (!extra.empty()) out << "[EXPLOITABLE] " << extra;
            if (r.unfreed_ptrs > 0) out << "Unfreed memory/resource. ";
            if (r.total_loop_depth >= 2) out << "Nested loop O(N^" << r.total_loop_depth << "). ";
            if (r.complexity >= 6) out << "High branching (" << r.complexity << "). ";
            out << "\n\n";
        }
        if (serial == 1) out << "  (None found in this category)\n\n";
    }

public:
    void generatePlainLanguageReport(const std::string& target_dir,
                                     const std::unordered_map<std::string, FunctionNode>& call_graph,
                                     const std::vector<FunctionRiskReport>& risk_reports,
                                     const std::vector<IntrusionAlert>& intrusions,
                                     const std::string& filename = "audit_report.txt") {
        std::ofstream out(filename);
        out << "====================================================================\n";
        out << "          GUARDAST-CORE: CATEGORIZED SECURITY AUDIT REPORT          \n";
        out << "====================================================================\n\n";

        int crit = 0, warn = 0, safe = 0;
        for (const auto& r : risk_reports) {
            if (r.status == "CRITICAL") crit++;
            else if (r.status == "WARNING") warn++;
            else safe++;
        }

        out << "[SUMMARY] Target: " << target_dir << " | Total: " << call_graph.size()
            << " (Critical: " << crit << ", Warning: " << warn << ", Safe: " << safe << ")\n\n";

        printCategory(out, "[CATEGORY 1: CRITICAL RISKS - FIX IMMEDIATELY]", "CRITICAL", call_graph, risk_reports);
        printCategory(out, "[CATEGORY 2: WARNINGS - NEEDS OPTIMIZATION]", "WARNING", call_graph, risk_reports);
        printCategory(out, "[CATEGORY 3: SAFE & CLEAN FUNCTIONS]", "SAFE", call_graph, risk_reports);

        out << "[CATEGORY 4: LIVE SYSTEM & NETWORK MONITOR]\n";
        out << "--------------------------------------------------------------------\n";
        if (intrusions.empty()) {
            out << "  System is clean. No suspicious network or memory activity.\n";
        } else {
            for (size_t i = 0; i < intrusions.size(); ++i) {
                const auto& a = intrusions[i];
                out << "  " << (i + 1) << ". Process: " << a.process_name << " (PID: " << a.pid << ") -> "
                    << a.threat_type << " [" << a.attacker_ip << ":" << a.remote_port << "]\n";
            }
        }
        out << "====================================================================\n";
        out.close();
    }
};
