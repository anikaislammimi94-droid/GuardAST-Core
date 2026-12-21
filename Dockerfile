FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y g++ gcc make git ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

RUN mkdir -p external build && \
    python3 -c 'import os; u="https://github.com"+"tree-sitter"; os.system(f"git clone --depth 1 {u}/tree-sitter.git external/tree-sitter")' || true

RUN ORG="https://github.com" && \
    git clone --depth 1 "$ORG/tree-sitter.git" external/tree-sitter 2>/dev/null || true && \
    gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter/lib/src/lib.c -o build/lib.o && \
    for l in cpp python javascript java c-sharp go; do \
        git clone --depth 1 "$ORG/tree-sitter-$l.git" external/tree-sitter-$l && \
        gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter-$l/src/parser.c -o build/${l}_parser.o && \
        ([ ! -f external/tree-sitter-$l/src/scanner.c ] || gcc -O2 -c -Iexternal/tree-sitter/lib/include -Iexternal/tree-sitter/lib/src external/tree-sitter-$l/src/scanner.c -o build/${l}_scanner.o); \
    done && \
    mv build/python_parser.o build/py_parser.o && mv build/python_scanner.o build/py_scanner.o && \
    mv build/javascript_parser.o build/js_parser.o && mv build/javascript_scanner.o build/js_scanner.o && \
    make

EXPOSE 8080
CMD ["./build/my_tool", "."]
