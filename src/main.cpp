#include <iostream>
#include <cstdlib>
#include "CustomGuard.hpp"
#include "LiveWebServer.hpp"

int main(int argc, char* argv[]) {
    uint64_t token = CustomGuard::enforceShield();
    std::cout << "[SHIELD] Active! Token: 0x" << std::hex << token << std::dec << "\n";
    std::string target = (argc > 1) ? argv[1] : ".";
    CustomGuard::verifyHeartbeat();

    #ifdef __linux__
        std::system("xdg-open http://127.0.0.1:8080 >/dev/null 2>&1 &");
    #elif defined(_WIN32)
        std::system("start http://127.0.0.1:8080");
    #endif

    LiveWebServer web;
    web.startServer(target, 8080);
    return 0;
}
