@echo off
echo Building GuardAST-Core for Windows...
g++ -std=c++17 -O2 -Iinclude -Iexternal/tree-sitter/lib/include src/main.cpp build/lib.o build/cpp_parser.o build/cpp_scanner.o build/py_parser.o build/py_scanner.o build/js_parser.o build/js_scanner.o build/java_parser.o build/c-sharp_parser.o build/c-sharp_scanner.o build/go_parser.o -lws2_32 -o build/my_tool.exe
echo Build Complete! Run: build\my_tool.exe .
pause
