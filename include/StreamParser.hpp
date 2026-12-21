#pragma once
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <filesystem>
#include <cstring>
#include <cmath>
#include <tree_sitter/api.h>

extern "C" {
    const TSLanguage *tree_sitter_cpp();
    const TSLanguage *tree_sitter_python();
    const TSLanguage *tree_sitter_javascript();
    const TSLanguage *tree_sitter_java();
    const TSLanguage *tree_sitter_c_sharp();
    const TSLanguage *tree_sitter_go();
}
namespace fs = std::filesystem;

struct FunctionNode {
    std::string name, language, file_path, vuln_details;
    int start_line = 0, max_loop_depth = 0, cyclomatic_complexity = 1;
    int unfreed_pointers = 0, comment_lines = 0, code_lines = 0;
    bool has_early_return_leak = false, receives_user_input = false;
    bool has_sql_injection = false, has_command_injection = false;
    bool has_path_traversal = false, has_hardcoded_secret = false, has_weak_crypto = false;
    bool has_float_money_bug = false, has_pii_log_leak = false, has_race_condition = false;
    std::vector<std::string> called_functions;
};

class StreamParser {
    std::string getNodeText(TSNode node, const std::string& src) {
        uint32_t s = ts_node_start_byte(node), e = ts_node_end_byte(node);
        return (s < src.size() && e <= src.size() && s < e) ? src.substr(s, e - s) : "";
    }
    std::string toLower(std::string s) { for (char& c : s) c = std::tolower(c); return s; }
    double calcEntropy(const std::string& str) {
        if (str.length() < 8) return 0.0;
        std::unordered_map<char, int> freq; for (char c : str) freq[c]++;
        double ent = 0.0;
        for (auto& [ch, cnt] : freq) { double p = (double)cnt / str.length(); ent -= p * std::log2(p); }
        return ent;
    }
    bool isSource(const std::string& t) {
        return t.find("req.body") != std::string::npos || t.find("req.query") != std::string::npos ||
               t.find("request.args") != std::string::npos || t.find("getParameter") != std::string::npos ||
               t.find("@RequestBody") != std::string::npos || t.find("FromBody") != std::string::npos;
    }
    void analyzeBody(TSNode node, const std::string& src, FunctionNode& fn, int depth, bool& ret, std::unordered_set<std::string>& tvars) {
        if (!ts_node_is_named(node)) return;
        const char* type = ts_node_type(node);
        std::string txt = getNodeText(node, src), low = toLower(txt);

        bool loop = (strstr(type, "for_") || strstr(type, "while_") || strcmp(type, "do_statement") == 0);
        if (loop) { depth++; fn.max_loop_depth = std::max(fn.max_loop_depth, depth); }
        if (loop || strstr(type, "if_") || strstr(type, "case_") || strstr(type, "catch_")) fn.cyclomatic_complexity++;
        if (strstr(type, "comment")) fn.comment_lines += (ts_node_end_point(node).row - ts_node_start_point(node).row + 1);

        if (low.find("md5")!=std::string::npos||low.find("sha1")!=std::string::npos||low.find("des")!=std::string::npos||low.find("ecb")!=std::string::npos){if(!fn.has_weak_crypto){fn.has_weak_crypto=true;fn.vuln_details+="[PCI-DSS 4.2 / BB ICT] Weak Crypto (MD5/SHA1/DES/ECB); ";}}
        if (strstr(type, "declaration") || strstr(type, "field") || strstr(type, "parameter")) {
            if ((low.find("double ") != std::string::npos || low.find("float ") != std::string::npos || low.find("float64") != std::string::npos) &&
                (low.find("balance") != std::string::npos || low.find("amount") != std::string::npos || low.find("price") != std::string::npos)) {
                if (!fn.has_float_money_bug) { fn.has_float_money_bug = true; fn.vuln_details += "[FinTech] Float/Double used for money (Use BigDecimal/Decimal); "; }
            }
        }
        if (strstr(type, "assignment") || strstr(type, "declarator") || strstr(type, "declaration")) {
            if (isSource(txt)) { fn.receives_user_input = true; TSNode l = ts_node_named_child(node, 0); if (!ts_node_is_null(l)) tvars.insert(getNodeText(l, src)); }
            if (low.find("secret") != std::string::npos || low.find("api_key") != std::string::npos || low.find("password") != std::string::npos) {
                size_t q1 = txt.find_first_of("\"'"), q2 = txt.find_last_of("\"'");
                if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1 + 6 && calcEntropy(txt.substr(q1 + 1, q2 - q1 - 1)) > 3.2 && !fn.has_hardcoded_secret) {
                    fn.has_hardcoded_secret = true; fn.vuln_details += "[PCI-DSS 3.4] Hardcoded Secret/Key; ";
                }
            }
        }
        if (strcmp(type, "new_expression") == 0) fn.unfreed_pointers++;
        else if (strcmp(type, "delete_expression") == 0) { if (fn.unfreed_pointers > 0) fn.unfreed_pointers--; if (ret) fn.has_early_return_leak = true; }
        else if (strstr(type, "return_") && fn.unfreed_pointers > 0) ret = true;

        if (strcmp(type, "call_expression") == 0 || strcmp(type, "call") == 0 || strcmp(type, "method_invocation") == 0 || strcmp(type, "invocation_expression") == 0) {
            std::string callee = txt.substr(0, txt.find('('));
            fn.called_functions.push_back(callee);
            bool tainted = isSource(txt);
            for (auto& v : tvars) if (!v.empty() && txt.find(v) != std::string::npos) tainted = true;

            if ((low.find("print") != std::string::npos || low.find("log") != std::string::npos) &&
                (low.find("pin") != std::string::npos || low.find("cvv") != std::string::npos || low.find("card") != std::string::npos || low.find("nid") != std::string::npos)) {
                if (!fn.has_pii_log_leak) { fn.has_pii_log_leak = true; fn.vuln_details += "[PCI-DSS 3.2] Sensitive Card/PIN/NID logged in plaintext; "; }
            }
            bool has_sql_kw = (low.find("select ") != std::string::npos || low.find("update ") != std::string::npos ||
                               low.find("insert ") != std::string::npos || low.find("delete ") != std::string::npos ||
                               low.find("drop ") != std::string::npos);
            bool has_dyn_var = (txt.find("+") != std::string::npos || txt.find("${") != std::string::npos ||
                                txt.find("{") != std::string::npos || txt.find("%s") != std::string::npos);
            if (has_sql_kw && (tainted || has_dyn_var) && !fn.has_sql_injection) {
                fn.has_sql_injection = true;
                fn.vuln_details += "[OWASP A03 / PCI-DSS 6.5.1] Critical SQL Injection (Dynamic Query); ";
            }
            if (callee == "os.system" || callee == "system" || callee == "eval" || callee == "exec") {
                if (!fn.has_command_injection) { fn.has_command_injection = true; fn.vuln_details += "[OWASP A03] Command Execution risk; "; }
            }
        }
        for (uint32_t i = 0; i < ts_node_named_child_count(node); ++i) analyzeBody(ts_node_named_child(node, i), src, fn, depth, ret, tvars);
    }
    void extractFunctions(TSNode node, const std::string& src, const std::string& fp, const std::string& lang, std::unordered_map<std::string, FunctionNode>& g) {
        if (!ts_node_is_named(node)) return;
        const char* type = ts_node_type(node);
        if (strcmp(type, "function_definition") == 0 || strcmp(type, "function_declaration") == 0 || strcmp(type, "method_definition") == 0 || strcmp(type, "method_declaration") == 0) {
            FunctionNode fn; fn.language = lang; fn.file_path = fp;
            fn.start_line = ts_node_start_point(node).row + 1;
            fn.code_lines = ts_node_end_point(node).row - fn.start_line + 2;
            TSNode n = ts_node_child_by_field_name(node, "name", 4);
            if (ts_node_is_null(n)) n = ts_node_child_by_field_name(node, "declarator", 10);
            if (ts_node_is_null(n)) {
                for (uint32_t k = 0; k < ts_node_child_count(node); ++k) {
                    TSNode ch = ts_node_child(node, k);
                    if (strcmp(ts_node_type(ch), "identifier") == 0) { n = ch; break; }
                }
            }
            if (!ts_node_is_null(n)) fn.name = getNodeText(n, src);
            else { TSNode d = ts_node_child_by_field_name(node, "name", 4); if (!ts_node_is_null(d)) { TSNode in = ts_node_child_by_field_name(d, "declarator", 10); fn.name = !ts_node_is_null(in) ? getNodeText(in, src) : getNodeText(d, src); } }
            if (fn.name.empty()) fn.name = "func_L" + std::to_string(fn.start_line);

            std::string full_low = toLower(getNodeText(node, src)), name_low = toLower(fn.name);
            if (name_low.find("transfer") != std::string::npos || name_low.find("withdraw") != std::string::npos || name_low.find("deduct") != std::string::npos) {
                if (full_low.find("synchronized") == std::string::npos && full_low.find("mutex") == std::string::npos && full_low.find("lock") == std::string::npos && full_low.find("for update") == std::string::npos) {
                    fn.has_race_condition = true; fn.vuln_details += "[FinTech] Double-Spending / Race Condition (Missing Lock); ";
                }
            }
            if ((name_low.find("transfer")!=std::string::npos||name_low.find("withdraw")!=std::string::npos||name_low.find("deduct")!=std::string::npos) &&
                full_low.find("<= 0")==std::string::npos && full_low.find("< 0")==std::string::npos && full_low.find("<=0")==std::string::npos) {
                fn.has_float_money_bug = true; fn.vuln_details += "[Banking Logic Flaw] Missing Negative/Zero Amount Validation (amount <= 0); ";
            }
            if ((name_low.find("balance")!=std::string::npos||name_low.find("statement")!=std::string::npos||name_low.find("account")!=std::string::npos) &&
                full_low.find("session")==std::string::npos && full_low.find("auth")==std::string::npos && full_low.find("token")==std::string::npos) {
                fn.has_path_traversal = true; fn.vuln_details += "[OWASP A01 / BB ICT] Potential IDOR (Account Access Without Session Check); ";
            }
            TSNode b = ts_node_child_by_field_name(node, "body", 4);
            if (!ts_node_is_null(b)) { bool ret = false; std::unordered_set<std::string> tv; analyzeBody(b, src, fn, 0, ret, tv); }
            g[fn.name] = fn; return;
        }
        for (uint32_t i = 0; i < ts_node_named_child_count(node); ++i) extractFunctions(ts_node_named_child(node, i), src, fp, lang, g);
    }
public:
    void propagateCrossFileTaint(std::unordered_map<std::string, FunctionNode>& g) {
        std::unordered_set<std::string> tainted_funcs;
        for (const auto& [id, fn] : g) if (fn.receives_user_input) tainted_funcs.insert(fn.name);
        for (auto& [id, fn] : g) {
            for (const auto& callee : fn.called_functions) {
                if (tainted_funcs.count(callee) && !fn.receives_user_input) {
                    fn.receives_user_input = true;
                    fn.vuln_details += "[Cross-File Taint] Inherits untrusted input from " + callee + "(); ";
                }
            }
        }
    }
    std::unordered_map<std::string, FunctionNode> scanDirectory(const std::string& dir) {
        std::unordered_map<std::string, FunctionNode> g;
        if (!fs::exists(dir)) return g;
        TSParser* p = ts_parser_new();
        for (auto& e : fs::recursive_directory_iterator(dir)) {
            if (!e.is_regular_file()) continue;
            std::string ps = e.path().string();
            if (ps.find("external") != std::string::npos || ps.find("build") != std::string::npos || ps.find(".git") != std::string::npos) continue;
            std::string ext = e.path().extension().string(); while(!ext.empty() && ext.back()<=32) ext.pop_back(); std::string lang = "";
            if (ext == ".cpp" || ext == ".hpp" || ext == ".h" || ext == ".c") { ts_parser_set_language(p, tree_sitter_cpp()); lang = "C/C++"; }
            else if (ext == ".py") { ts_parser_set_language(p, tree_sitter_python()); lang = "Python"; }
            else if (ext == ".js" || ext == ".ts") { ts_parser_set_language(p, tree_sitter_javascript()); lang = "Node.js"; }
            else if (ext == ".java") { ts_parser_set_language(p, tree_sitter_java()); lang = "Java Core"; }
            else if (ext == ".cs") { ts_parser_set_language(p, tree_sitter_c_sharp()); lang = "C# .NET"; }
            else if (ext == ".go") { ts_parser_set_language(p, tree_sitter_go()); lang = "Go FinTech"; }
            else if (ext == ".sql") {
                std::ifstream sf(ps); std::stringstream sb; sb << sf.rdbuf(); std::string sql_txt = toLower(sb.str());
                FunctionNode fn; fn.language = "Database SQL"; fn.file_path = ps; fn.start_line = 1; fn.code_lines = 15;
                fn.name = e.path().stem().string() + "_query"; 
                if (sql_txt.find("grant all") != std::string::npos || sql_txt.find("drop table") != std::string::npos ||
                    sql_txt.find("password") != std::string::npos || sql_txt.find("exec(") != std::string::npos) {
                    fn.has_sql_injection = true;
                    fn.vuln_details += "[Database Security] High-Privilege / Destructive SQL or Plaintext Secret; ";
                }
                g[ps + ":" + fn.name] = fn; continue;
            }
            else continue;
            std::ifstream f(ps); std::stringstream buf; buf << f.rdbuf(); std::string sc = buf.str();
            TSTree* t = ts_parser_parse_string(p, nullptr, sc.c_str(), sc.length());
            if (t) { extractFunctions(ts_tree_root_node(t), sc, ps, lang, g); ts_tree_delete(t); }
        }
        ts_parser_delete(p); propagateCrossFileTaint(g); return g;
    }
};
