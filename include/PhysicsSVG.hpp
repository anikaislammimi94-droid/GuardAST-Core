#pragma once
#include <fstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include "StreamParser.hpp"
#include "ThreatMatrix.hpp"

class PhysicsSVG {
    std::string esc(const std::string& s) {
        std::string out;
        for (char c : s) {
            if (c == '&') out += "&amp;";
            else if (c == '<') out += "&lt;";
            else if (c == '>') out += "&gt;";
            else out += c;
        }
        return out;
    }

    void drawHacker(std::ofstream& svg, double x, double y, double sc, const std::string& col) {
        svg << "<g transform=\"translate(" << x << "," << y << ") scale(" << sc << ")\" opacity=\"0.85\">\n"
            << "<animateTransform attributeName=\"transform\" type=\"translate\" values=\"" << x << "," << y << ";" << x << "," << (y - 10) << ";" << x << "," << y << "\" dur=\"3.5s\" repeatCount=\"indefinite\"/>\n"
            << "<path d=\"M30 10 C15 10,8 24,8 40 L4 65 L56 65 L52 40 C52 24,45 10,30 10 Z\" fill=\"#0f172a\" stroke=\"" << col << "\" stroke-width=\"2\"/>\n"
            << "<path d=\"M30 18 C21 18,17 26,18 36 C20 44,40 44,42 36 C43 26,39 18,30 18 Z\" fill=\"#020617\"/>\n"
            << "<ellipse cx=\"24\" cy=\"30\" rx=\"3\" ry=\"1.5\" fill=\"#38bdf8\"/>\n"
            << "<ellipse cx=\"36\" cy=\"30\" rx=\"3\" ry=\"1.5\" fill=\"#a855f7\"/>\n"
            << "<rect x=\"12\" y=\"46\" width=\"36\" height=\"20\" rx=\"2\" fill=\"#1e1b4b\" stroke=\"#38bdf8\" stroke-width=\"1.5\"/>\n"
            << "<circle cx=\"30\" cy=\"56\" r=\"2.5\" fill=\"#a855f7\"/></g>\n";
    }

    void drawCard(std::ofstream& svg, double x, double y, const std::string& title, const std::string& sub, int score, const std::string& bg, const std::string& ac) {
        double bw = std::max(8.0, (score / 100.0) * 204.0);
        svg << "<g><title>" << esc(title + " | " + sub) << "</title>\n"
            << "<rect x=\"" << x << "\" y=\"" << y << "\" width=\"228\" height=\"72\" rx=\"10\" fill=\"" << bg << "\" fill-opacity=\"0.85\" stroke=\"" << ac << "\" stroke-width=\"1.5\"/>\n"
            << "<circle cx=\"" << (x + 16) << "\" cy=\"" << (y + 22) << "\" r=\"4\" fill=\"" << ac << "\"/>\n"
            << "<text x=\"" << (x + 28) << "\" y=\"" << (y + 26) << "\" fill=\"#f8fafc\" font-size=\"13\" font-weight=\"bold\">" << esc(title.substr(0, 22)) << "</text>\n"
            << "<text x=\"" << (x + 14) << "\" y=\"" << (y + 46) << "\" fill=\"#cbd5e1\" font-size=\"11\">" << esc(sub) << "</text>\n"
            << "<rect x=\"" << (x + 12) << "\" y=\"" << (y + 56) << "\" width=\"204\" height=\"5\" rx=\"2.5\" fill=\"#020617\"/>\n"
            << "<rect x=\"" << (x + 12) << "\" y=\"" << (y + 56) << "\" width=\"" << bw << "\" height=\"5\" rx=\"2.5\" fill=\"" << ac << "\"/></g>\n";
    }

public:
    void generateReport(const std::unordered_map<std::string, FunctionNode>& cg, const std::vector<FunctionRiskReport>& reps, const std::vector<IntrusionAlert>& ints, const std::string& out_f = "report.svg") {
        std::vector<FunctionRiskReport> crit, warn, safe;
        for (const auto& r : reps) {
            if (r.status == "CRITICAL") crit.push_back(r);
            else if (r.status == "WARNING") warn.push_back(r);
            else safe.push_back(r);
        }
        size_t rows = std::max({crit.size(), warn.size(), safe.size(), ints.size(), (size_t)3});
        double W = 1140.0, colH = 80.0 + rows * 84.0, H = 270.0 + colH;
        int pct = (int)std::round(((double)safe.size() / std::max(1, (int)reps.size())) * 100.0);
        double circ = 163.36, dash = (pct / 100.0) * circ;

        std::ofstream svg(out_f);
        svg << "<svg xmlns=\"http://w3.org\" width=\"" << W << "\" height=\"" << H << "\" style=\"background:#04060e;font-family:Segoe UI,Consolas,monospace;\">\n";

        // Blue & Purple Binary Rain
        svg << "<g opacity=\"0.35\">\n";
        std::srand(42);
        for (int c = 0; c < 55; ++c) {
            double bx = 12.0 + c * 20.5, dur = 3.5 + (std::rand() % 45) / 10.0, del = -(std::rand() % 40) / 10.0;
            std::string col = (c % 2 == 0) ? "#38bdf8" : "#a855f7";
            svg << "<g><animateTransform attributeName=\"transform\" type=\"translate\" from=\"0,-280\" to=\"0," << H << "\" dur=\"" << dur << "s\" begin=\"" << del << "s\" repeatCount=\"indefinite\"/>\n";
            for (int r = 0; r < 25; ++r) {
                svg << "<text x=\"" << bx << "\" y=\"" << (r * 16) << "\" fill=\"" << col << "\" font-size=\"12\" font-weight=\"bold\">" << (std::rand() % 2) << "</text>\n";
            }
            svg << "</g>\n";
        }
        svg << "</g>\n";

        // Floating Hacker Icons
        drawHacker(svg, 265, 130, 1.05, "#38bdf8");
        drawHacker(svg, 815, 130, 1.05, "#a855f7");

        // Header Banner
        svg << "<rect x=\"30\" y=\"24\" width=\"1080\" height=\"74\" rx=\"12\" fill=\"#0f172a\" fill-opacity=\"0.88\" stroke=\"#a855f7\" stroke-width=\"1.5\"/>\n";
        drawHacker(svg, 44, 28, 0.9, "#a855f7");
        svg << "<text x=\"112\" y=\"56\" fill=\"#38bdf8\" font-size=\"22\" font-weight=\"bold\">GUARDAST-CORE // CYBER THREAT &amp; AST MATRIX</text>\n"
            << "<text x=\"112\" y=\"80\" fill=\"#c084fc\" font-size=\"12\">Multi-Language AST Scanner  •  Anti-Debug Shield Active  •  Live Host Radar</text>\n"
            << "<rect x=\"930\" y=\"42\" width=\"156\" height=\"34\" rx=\"17\" fill=\"#064e3b\" stroke=\"#10b981\" stroke-width=\"1.5\"/>\n"
            << "<text x=\"952\" y=\"64\" fill=\"#34d399\" font-size=\"12\" font-weight=\"bold\">● SHIELD VERIFIED</text>\n";

        // 4 KPI Cards
        svg << "<rect x=\"30\" y=\"116\" width=\"252\" height=\"96\" rx=\"12\" fill=\"#090d1a\" fill-opacity=\"0.85\" stroke=\"#38bdf8\" stroke-width=\"1.2\"/>\n"
            << "<circle cx=\"82\" cy=\"164\" r=\"26\" fill=\"none\" stroke=\"#1e293b\" stroke-width=\"7\"/>\n"
            << "<circle cx=\"82\" cy=\"164\" r=\"26\" fill=\"none\" stroke=\"#10b981\" stroke-width=\"7\" stroke-dasharray=\"" << dash << " " << circ << "\" transform=\"rotate(-90 82 164)\"/>\n"
            << "<text x=\"68\" y=\"169\" fill=\"#f8fafc\" font-size=\"13\" font-weight=\"bold\">" << pct << "%</text>\n"
            << "<text x=\"124\" y=\"154\" fill=\"#94a3b8\" font-size=\"12\">CODE HEALTH</text>\n"
            << "<text x=\"124\" y=\"180\" fill=\"#f8fafc\" font-size=\"20\" font-weight=\"bold\">" << safe.size() << "/" << reps.size() << " Safe</text>\n"
            << "<rect x=\"306\" y=\"116\" width=\"252\" height=\"96\" rx=\"12\" fill=\"#090d1a\" fill-opacity=\"0.85\" stroke=\"#ef4444\" stroke-width=\"1.2\"/>\n"
            << "<text x=\"328\" y=\"148\" fill=\"#f87171\" font-size=\"12\" font-weight=\"bold\">CRITICAL RISKS</text>\n"
            << "<text x=\"328\" y=\"186\" fill=\"#ef4444\" font-size=\"30\" font-weight=\"bold\">" << crit.size() << "</text>\n"
            << "<rect x=\"582\" y=\"116\" width=\"252\" height=\"96\" rx=\"12\" fill=\"#090d1a\" fill-opacity=\"0.85\" stroke=\"#f59e0b\" stroke-width=\"1.2\"/>\n"
            << "<text x=\"604\" y=\"148\" fill=\"#fbbf24\" font-size=\"12\" font-weight=\"bold\">WARNINGS</text>\n"
            << "<text x=\"604\" y=\"186\" fill=\"#f59e0b\" font-size=\"30\" font-weight=\"bold\">" << warn.size() << "</text>\n"
            << "<rect x=\"858\" y=\"116\" width=\"252\" height=\"96\" rx=\"12\" fill=\"#090d1a\" fill-opacity=\"0.85\" stroke=\"#a855f7\" stroke-width=\"1.2\"/>\n"
            << "<text x=\"880\" y=\"148\" fill=\"#c084fc\" font-size=\"12\" font-weight=\"bold\">LIVE CONNECTIONS</text>\n"
            << "<text x=\"880\" y=\"186\" fill=\"#a855f7\" font-size=\"30\" font-weight=\"bold\">" << ints.size() << "</text>\n";

        double cx[4] = {30, 306, 582, 858};
        const char* ct[4] = {"CRITICAL RISKS", "WARNINGS", "SAFE FUNCTIONS", "LIVE HOST RADAR"};
        const char* cc[4] = {"#ef4444", "#f59e0b", "#10b981", "#a855f7"};
        for (int c = 0; c < 4; ++c) {
            svg << "<rect x=\"" << cx[c] << "\" y=\"232\" width=\"252\" height=\"" << colH << "\" rx=\"12\" fill=\"#070b17\" fill-opacity=\"0.8\" stroke=\"#1e293b\" stroke-width=\"1.5\"/>\n"
                << "<text x=\"" << (cx[c] + 16) << "\" y=\"260\" fill=\"" << cc[c] << "\" font-size=\"13\" font-weight=\"bold\">" << ct[c] << "</text>\n";
        }

        for (size_t i = 0; i < crit.size(); ++i) drawCard(svg, 42, 285 + i * 82, std::to_string(i + 1) + ". " + crit[i].name, "Risk: " + std::to_string(crit[i].risk_score) + "/100 | L" + std::to_string(crit[i].start_line), crit[i].risk_score, "#450a0a", "#ef4444");
        for (size_t i = 0; i < warn.size(); ++i) drawCard(svg, 318, 285 + i * 82, std::to_string(i + 1) + ". " + warn[i].name, "Risk: " + std::to_string(warn[i].risk_score) + "/100 | L" + std::to_string(warn[i].start_line), warn[i].risk_score, "#451a03", "#f59e0b");
        for (size_t i = 0; i < safe.size(); ++i) drawCard(svg, 594, 285 + i * 82, std::to_string(i + 1) + ". " + safe[i].name, "Risk: " + std::to_string(safe[i].risk_score) + "/100 | L" + std::to_string(safe[i].start_line), std::max(10, safe[i].risk_score), "#022c22", "#10b981");
        for (size_t i = 0; i < ints.size(); ++i) drawCard(svg, 870, 285 + i * 82, ints[i].process_name + " [PID:" + std::to_string(ints[i].pid) + "]", ints[i].attacker_ip + ":" + std::to_string(ints[i].remote_port), 85, "#2e1065", "#a855f7");

        svg << "</svg>\n";
        svg.close();
    }
};
