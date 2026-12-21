FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y g++ gcc make git ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

# সবগুলো Tree-sitter পার্সার (C++, Python, JS, Java, C#, Go) ডাউনলোড ও কম্পাইল করা
RUN mkdir -p external build && \
    ORG="https://github.com" && \
    git clone --depth 1 "$ORG/tree-sitter.git" external/tree-sitter && \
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
