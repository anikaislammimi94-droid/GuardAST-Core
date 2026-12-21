#include <cstdlib>
#include <iostream>
#include <string>
#include "CustomGuard.hpp"
#include "LiveWebServer.hpp"

int main(int argc, char* argv[]) {
    uint64_t token = CustomGuard::enforceShield();
    std::cout << "[SHIELD] Active! Token: 0x" << std::hex << token << std::dec << "\n";
    std::string target = ".";
    bool defend = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--defend") defend = true;
        else target = a;
    }
    CustomGuard::verifyHeartbeat();
    LiveWebServer web;
    web.setDefend(defend);
    const char* env_p = std::getenv("PORT"); int port = env_p ? std::stoi(env_p) : 8080; web.startServer(target, port);
    return 0;
}
