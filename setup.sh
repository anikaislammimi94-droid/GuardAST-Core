#!/bin/bash
echo "[1/3] Cloning Tree-sitter parsers..."
mkdir -p external build
ORG="https://github.com"
git clone --depth 1 "$ORG/tree-sitter.git" external/tree-sitter
git clone --depth 1 "$ORG/tree-sitter-cpp.git" external/tree-sitter-cpp
git clone --depth 1 "$ORG/tree-sitter-python.git" external/tree-sitter-python
git clone --depth 1 "$ORG/tree-sitter-javascript.git" external/tree-sitter-javascript

echo "[2/3] Compiling parsers..."
gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter/lib/src/lib.c && mv lib.o build/
gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter-cpp/src/parser.c external/tree-sitter-cpp/src/scanner.c && mv parser.o build/cpp_parser.o && mv scanner.o build/cpp_scanner.o
gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter-python/src/parser.c external/tree-sitter-python/src/scanner.c && mv parser.o build/py_parser.o && mv scanner.o build/py_scanner.o
gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter-javascript/src/parser.c external/tree-sitter-javascript/src/scanner.c && mv parser.o build/js_parser.o && mv scanner.o build/js_scanner.o

echo "[3/3] Building GuardAST-Core & Launching Web UI..."
make run
