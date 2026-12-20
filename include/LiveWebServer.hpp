#pragma once
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include "StreamParser.hpp"
#include "ThreatMatrix.hpp"

#if defined(_WIN32) || defined(_WIN64)
    #define WEB_WIN
    #include <winsock2.h>
    #pragma comment(lib, "ws2_32.lib")
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <unistd.h>
#endif

class LiveWebServer {
    std::string esc(const std::string& s) {
        std::string o;
        for (char c : s) {
            if (c == '"') o += "\\\"";
            else if (c == '\\') o += "\\\\";
            else if (c == '\n' || c == '\r') o += " ";
            else o += c;
        }
        return o;
    }
    std::string getJSON(const std::string& dir) {
        StreamParser p; auto cg = p.scanDirectory(dir);
        ThreatMatrix m; auto reps = m.evaluateStaticCode(cg); auto ints = m.scanRuntimeIntrusion();
        std::stringstream j; j << "{\"functions\":[";
        for (size_t i = 0; i < reps.size(); ++i) {
            const auto& r = reps[i];
            j << "{\"name\":\"" << esc(r.name) << "\",\"lang\":\"" << esc(cg[r.name].language)
              << "\",\"file\":\"" << esc(r.file_path) << "\",\"line\":" << r.start_line
              << ",\"score\":" << r.risk_score << ",\"status\":\"" << r.status
              << "\",\"loops\":" << r.total_loop_depth << ",\"comp\":" << r.complexity
              << ",\"vuln\":\"" << esc(cg[r.name].vuln_details) << "\"}";
            if (i + 1 < reps.size()) j << ",";
        }
        j << "],\"intrusions\":[";
        for (size_t i = 0; i < ints.size(); ++i) {
            j << "{\"pid\":" << ints[i].pid << ",\"proc\":\"" << esc(ints[i].process_name)
              << "\",\"ip\":\"" << esc(ints[i].attacker_ip) << "\",\"port\":" << ints[i].remote_port << "}";
            if (i + 1 < ints.size()) j << ",";
        }
        j << "]}";
        return j.str();
    }
public:
    void startServer(const std::string& dir, int port = 8080) {
    #ifdef WEB_WIN
        WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
    #endif
        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1; setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(port);
        if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { std::cerr << "Port busy\n"; return; }
        listen(sfd, 10);
        std::cout << "\n[LIVE WEB] Open in browser: http://127.0.0.1:" << port << "\n";
        while (true) {
            int cfd = accept(sfd, nullptr, nullptr);
            if (cfd < 0) continue;
            char buf[1024] = {0}; recv(cfd, buf, sizeof(buf) - 1, 0);
            std::string req(buf), body, ct;
            if (req.find("GET /api/live") != std::string::npos) {
                body = getJSON(dir); ct = "application/json";
            } else {
                std::ifstream f("build/dashboard.html"); std::stringstream ss; ss << f.rdbuf();
                body = ss.str(); ct = "text/html";
            }
            std::string res = "HTTP/1.1 200 OK\r\nContent-Type: " + ct + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            send(cfd, res.c_str(), res.size(), 0);
        #ifdef WEB_WIN
            closesocket(cfd);
        #else
            close(cfd);
        #endif
        }
    }
};
