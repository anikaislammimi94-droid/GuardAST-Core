CXX = g++
CXXFLAGS = -std=c++17 -O2 -pthread -Iinclude -Iexternal/tree-sitter/lib/include
OBJS = build/lib.o build/cpp_parser.o build/cpp_scanner.o build/py_parser.o build/py_scanner.o build/js_parser.o build/js_scanner.o

all:
	$(CXX) $(CXXFLAGS) src/main.cpp $(OBJS) -o build/my_tool

run: all
	./build/my_tool .

clean:
	rm -f build/my_tool report.svg audit_report.txt
