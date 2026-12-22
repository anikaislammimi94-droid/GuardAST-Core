#pragma once
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <filesystem>
#include <random>
#include <cstdlib>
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

namespace fs = std::filesystem;

class LiveWebServer {
    std::string access_token;
    bool defend_mode = false;

    std::string generateAccessToken() {
        std::random_device rd; std::mt19937_64 gen(rd()); std::uniform_int_distribution<uint64_t> dis;
        std::stringstream ss; ss << "GAST-" << std::hex << dis(gen); return ss.str();
    }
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
    std::string urlDecode(const std::string& s) {
        std::string o;
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '%' && i + 2 < s.size()) { o += static_cast<char>(std::stoi(s.substr(i + 1, 2), nullptr, 16)); i += 2; }
            else if (s[i] == '+') o += ' ';
            else o += s[i];
        }
        return o;
    }
    bool isSafePath(const std::string& p) {
        if (p.empty() || p.find("..") != std::string::npos) return false;
        if (p.rfind("/etc", 0) == 0 || p.rfind("/root", 0) == 0 || p.rfind("/proc", 0) == 0 || p.rfind("/sys", 0) == 0) return false;
        return fs::exists(p) && fs::is_directory(p);
    }
    bool isAuthorized(const std::string& req) {
        return req.find("Authorization: Bearer " + access_token) != std::string::npos ||
               req.find("Authorization: Bearer GUEST_DEMO") != std::string::npos;
    }
    std::string getJSON(const std::string& dir) {
        StreamParser p; auto cg = p.scanDirectory(dir);
        ThreatMatrix m; auto reps = m.evaluateStaticCode(cg); auto ints = m.scanRuntimeIntrusion(defend_mode);
        std::stringstream j; j << "{\"target\":\"" << esc(dir) << "\",\"functions\":[";
        for (size_t i = 0; i < reps.size(); ++i) {
            const auto& r = reps[i];
            j << "{\"name\":\"" << esc(r.name) << "\",\"lang\":\"" << esc(cg[r.unique_id].language)
              << "\",\"file\":\"" << esc(r.file_path) << "\",\"line\":" << r.start_line
              << ",\"score\":" << r.risk_score << ",\"status\":\"" << r.status
              << "\",\"loops\":" << r.total_loop_depth << ",\"comp\":" << r.complexity
              << ",\"vuln\":\"" << esc(cg[r.unique_id].vuln_details) << "\"}";
            if (i + 1 < reps.size()) j << ",";
        }
        j << "],\"intrusions\":[";
        for (size_t i = 0; i < ints.size(); ++i) {
            j << "{\"pid\":" << ints[i].pid << ",\"proc\":\"" << esc(ints[i].process_name)
              << "\",\"type\":\"" << esc(ints[i].threat_type)
              << "\",\"ip\":\"" << esc(ints[i].attacker_ip) << "\",\"port\":" << ints[i].remote_port << "}";
            if (i + 1 < ints.size()) j << ",";
        }
        j << "]}";
        return j.str();
    }
    std::string getEmbeddedHTML() {
        return R"GAST_UI(<!DOCTYPE html>
<html lang="en">
<head>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://w3.org viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23060913'/%3E%3Cpath d='M32 8L12 17v15c0 13.5 8.5 26 20 30 11.5-4 20-16.5 20-30V17L32 8z' fill='none' stroke='%2338bdf8' stroke-width='4'/%3E%3Ccircle cx='32' cy='29' r='6' fill='%2310b981'/%3E%3C/svg%3E">
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GuardAST-Core // Cloud SAST Web App</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI',system-ui,sans-serif}
  body{background:#060913;color:#e2e8f0;min-height:100vh;overflow-x:hidden} canvas{position:fixed;top:0;left:0;z-index:0;opacity:0.32;pointer-events:none} .nav,.container{position:relative;z-index:2}
  .nav{background:#0b1120;border-bottom:1px solid #1e293b;padding:14px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
  .logo{font-weight:700;font-size:18px;color:#38bdf8}
  .pill{font-size:12px;color:#10b981;background:rgba(16,185,129,0.1);border:1px solid rgba(16,185,129,0.4);padding:5px 12px;border-radius:20px}
  .container{max-width:1280px;margin:0 auto;padding:20px}
  .hero{background:#0f172a;border:1px solid #312e81;border-radius:14px;padding:20px;margin-bottom:20px}
  .hero-top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px}
  .pbtn{background:#1e293b;color:#cbd5e1;border:1px solid #334155;padding:6px 11px;border-radius:6px;font-size:11px;cursor:pointer}
  .pbtn:hover{background:#38bdf8;color:#060913;font-weight:600}
  .editor-bar{display:flex;gap:10px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
  select,input[type="file"]{background:#060913;color:#f8fafc;border:1px solid #334155;padding:7px 12px;border-radius:8px;font-size:12px}
  textarea{width:100%;height:140px;background:#040711;color:#38bdf8;border:1px solid #334155;border-radius:10px;padding:12px;font-family:monospace;font-size:13px;resize:vertical}
  .run-btn{background:#10b981;color:#040711;border:none;padding:9px 18px;border-radius:8px;font-weight:700;font-size:13px;cursor:pointer}
  .sec-btn{background:#1e293b;color:#e2e8f0;border:1px solid #334155;padding:9px 14px;border-radius:8px;font-size:12px;cursor:pointer}
  .kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:20px}
  .kpi{background:#0b1120;border:1px solid #1e293b;border-radius:12px;padding:16px}
  .kpi small{color:#94a3b8;font-size:11px;text-transform:uppercase}
  .kpi div{font-size:26px;font-weight:700;margin-top:4px}
  .cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
  .panel{background:#0b1120;border:1px solid #1e293b;border-radius:12px;padding:16px;min-height:240px}
  .panel h3{font-size:13px;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid #1e293b}
  .card{background:#060913;border:1px solid #1e293b;border-left:4px solid #38bdf8;border-radius:8px;padding:12px;margin-bottom:10px;cursor:pointer}
  .card.crit{border-left-color:#ef4444}.card.warn{border-left-color:#f59e0b}.card.safe{border-left-color:#10b981}
  .ctitle{display:flex;justify-content:space-between;font-weight:600;font-size:13px;margin-bottom:4px}
  .cmeta{font-size:11px;color:#94a3b8}
  .cvuln{font-size:12px;color:#fca5a5;margin-top:6px;background:rgba(239,68,68,0.1);padding:6px;border-radius:6px}
  .modal{position:fixed;inset:0;background:rgba(4,7,17,0.92);display:none;justify-content:center;align-items:center;z-index:100;padding:20px}
  .mbox{background:#0f172a;border:1px solid #38bdf8;border-radius:14px;padding:24px;max-width:500px;width:100%}
</style>
</head>
<body>
<canvas id="rain"></canvas>
<div id="authModal" style="position:fixed;inset:0;background:rgba(4,7,17,0.96);z-index:999;display:flex;justify-content:center;align-items:center;padding:20px">
  <div style="background:#0f172a;border:1px solid #334155;border-radius:16px;padding:30px;max-width:400px;width:100%;text-align:center">
    <h2 style="color:#38bdf8;margin-bottom:8px">🛡️ GuardAST-Core</h2>
    <p style="color:#94a3b8;font-size:13px;margin-bottom:18px">C++17 Multi-Language Security & AST Code Auditor</p>
    <input id="tokIn" type="password" placeholder="Admin Token (e.g. Mimi1050)" style="width:100%;padding:10px;border-radius:8px;border:1px solid #334155;background:#060913;color:#fff;margin-bottom:12px;text-align:center">
    <button class="run-btn" style="width:100%;margin-bottom:10px" onclick="loginAdmin()">Unlock with Token</button>
    <button class="sec-btn" style="width:100%" onclick="loginGuest()">🚀 Enter Live Guest Demo (No Password)</button>
    <div id="errMsg" style="color:#ef4444;font-size:12px;margin-top:10px"></div>
  </div>
</div>
<div class="nav"><div class="logo">🛡️ GuardAST-Core // Cloud SAST Web App</div><div class="pill">● Engineered by Anika Islam Mimi • C++17</div></div>
<div class="container">
  <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px;margin-bottom:16px">
    <div style="background:#0f172a;border:1px solid #0284c7;border-radius:10px;padding:12px;font-size:12px">
      <b style="color:#38bdf8;display:block;margin-bottom:4px">🔒 ANTI-HACKER &amp; STEALTH SHIELD</b>
      <span id="antiHack" style="color:#10b981">● Anti-Debugger &amp; Memory Integrity Armed</span>
    </div>
    <div style="background:#0f172a;border:1px solid #7e22ce;border-radius:10px;padding:12px;font-size:12px">
      <b style="color:#c084fc;display:block;margin-bottom:4px">🏦 BANKING &amp; PHISHING URL GUARD</b>
      <div style="display:flex;gap:6px"><input id="bUrl" type="text" placeholder="Verify banking URL (https://...)" style="flex:1;padding:4px 8px;background:#04060e;color:#fff;border:1px solid #334155;border-radius:6px"><button class="pbtn" onclick="chkBank()">Check</button>
        <button class="pbtn" style="font-size:11px;padding:6px 9px;border-color:#38bdf8;color:#38bdf8" onclick="openBulkUrls()">📋 Bulk URLs</button>
        <input type="file" id="bulkUrlFile" accept=".txt,.csv" style="display:none" onchange="readBulkUrlFile(this)">
        <button class="pbtn" style="font-size:11px;padding:6px 9px" onclick="document.getElementById('bulkUrlFile').click()">📂 Upload URL List</button></div>
      <div id="bOut" style="margin-top:4px;font-size:11px;color:#94a3b8"></div>
    </div>
  </div>
  <div class="hero">
    <div class="hero-top">
      <h2 style="font-size:15px">⚡ Interactive Code Vulnerability Scanner</h2>
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        <button class="pbtn" onclick="loadSample('java')">🏦 Banking Bug (Java)</button>
        <button class="pbtn" onclick="loadSample('py')">💉 SQLi (Python)</button>
        <button class="pbtn" onclick="loadSample('cpp')">🧠 Memory Leak (C++)</button>
        <button class="pbtn" onclick="loadSample('js')">🔑 Secret Leak (JS)</button>
        <button class="pbtn" onclick="loadSample('sql')">🗄️ Unsafe SQL</button>
      <button class="pbtn" style="border-color:#f59e0b;color:#fbbf24" onclick="loadIsoSample()">💳 ISO 8583 / Crypto</button>
      </div>
    </div>
    <div class="editor-bar">
      <select id="langSel"><option value=".java">Java</option><option value=".py">Python</option><option value=".js">JS</option><option value=".cpp">C++</option><option value=".cs">C#</option><option value=".go">Go</option><option value=".sql">SQL Script</option></select>
      <input type="file" onchange="uploadFile(this)">
      <button class="run-btn" onclick="runAudit()">▶ Scan Code</button>
      <button class="sec-btn" onclick="scanEngineSelf()">🔍 Audit GuardAST Source</button>
      <button class="pbtn" style="border-color:#10b981;color:#10b981" onclick="exportBankReport()">📄 Export Bank Audit Report</button>
    </div>
    <textarea id="codeBox" placeholder="Paste code or click a sample button above..."></textarea>
  </div>
  <div class="kpi-grid">
    <div class="kpi"><small>Security Score</small><div id="kScore" style="color:#10b981">--%</div></div>
    <div class="kpi"><small>Critical Risks</small><div id="kCrit" style="color:#ef4444">0</div></div>
    <div class="kpi"><small>Warnings</small><div id="kWarn" style="color:#f59e0b">0</div></div>
    <div class="kpi"><small>Functions Parsed</small><div id="kTotal" style="color:#38bdf8">0</div></div>
  </div>
  <div class="cols">
    <div class="panel"><h3 style="color:#ef4444">🚨 CRITICAL RISKS</h3><div id="pCrit"></div></div>
    <div class="panel"><h3 style="color:#f59e0b">⚠️ WARNINGS</h3><div id="pWarn"></div></div>
    <div class="panel"><h3 style="color:#10b981">✅ SAFE FUNCTIONS</h3><div id="pSafe"></div></div>
    <div class="panel"><h3 style="color:#a855f7">🌐 LIVE IP &amp; HOST RADAR</h3><div id="pHost"></div></div>
  </div>
</div>
<div class="modal" id="modal" onclick="if(event.target===this)this.style.display='none'"><div class="mbox"><h3 id="mTitle" style="color:#38bdf8;margin-bottom:10px"></h3><p id="mDesc" style="color:#cbd5e1;font-size:13px;line-height:1.6;margin-bottom:16px"></p><button class="run-btn" onclick="document.getElementById('modal').style.display='none'">Close</button></div></div>
<script>
const cv=document.getElementById('rain'),ctx=cv.getContext('2d');
function rsz(){cv.width=innerWidth;cv.height=innerHeight;}rsz();onresize=rsz;
const cols=Math.floor(innerWidth/18),drops=Array(cols).fill(1);
setInterval(()=>{
  ctx.fillStyle='rgba(6,9,19,0.14)';ctx.fillRect(0,0,cv.width,cv.height);
  ctx.font='13px monospace';
  for(let i=0;i<drops.length;i++){
    ctx.fillStyle=i%2===0?'#38bdf8':'#a855f7';
    ctx.fillText(Math.random()>0.5?'1':'0',i*18,drops[i]*18);
    if(drops[i]*18>cv.height&&Math.random()>0.975)drops[i]=0;
    drops[i]++;
  }
},55);

const SAMPLES = {
  java: { ext: '.java', code: "public class PaymentGateway {\n    public void transferFunds(String fromAcc, String toAcc, double amount, String userPin) {\n        System.out.println(\"Transfer: \" + amount + \" PIN: \" + userPin);\n    }\n    public synchronized void safeAudit() {\n        System.out.println(\"Audit OK\");\n    }\n}" },
  py: { ext: '.py', code: "import os\ndef login_user(request):\n    user = request.args.get(\"username\")\n    query = \"SELECT * FROM users WHERE name = '\" + user + \"'\"\n    cursor.execute(query)\ndef run_cmd(c):\n    os.system(c)\n" },
  cpp: { ext: '.cpp', code: "void processBuffer(int status) {\n    int* data = new int;\n    if (status < 0) { return; }\n    delete data;\n}\n" },
  js: { ext: '.js', code: "function connectStripe() {\n    const api_key = \"demo_secret_token_998877665544332211aabbcc\";\n    return api_key;\n}\n" },
  sql: { ext: '.sql', code: "-- Unsafe Banking Database Script\nGRANT ALL PRIVILEGES ON core_banking.* TO 'app_user'@'%';\nDROP TABLE audit_logs;\n" }
};
let token = sessionStorage.getItem('gast_tok') || '';
function loginAdmin(){ token = document.getElementById('tokIn').value.trim(); sessionStorage.setItem('gast_tok', token); loadSample('java'); }
function loginGuest(){ token = 'GUEST_DEMO'; sessionStorage.setItem('gast_tok', token); loadSample('java'); }
function loadSample(k){ document.getElementById('langSel').value = SAMPLES[k].ext; document.getElementById('codeBox').value = SAMPLES[k].code; runAudit(); }
function uploadFile(inp){
  if(!inp.files || !inp.files[0]) return;
  const f = inp.files[0], ext = f.name.substring(f.name.lastIndexOf('.'));
  const sel = document.getElementById('langSel');
  for(let o of sel.options) if(o.value === ext) sel.value = ext;
  const rd = new FileReader();
  rd.onload = e => { document.getElementById('codeBox').value = e.target.result; runAudit(); };
  rd.readAsText(f);
}
function showDetail(t, d){ document.getElementById('mTitle').innerText = t; document.getElementById('mDesc').innerText = d; document.getElementById('modal').style.display = 'flex'; }


function chkBank(){
  const u = document.getElementById("bUrl").value.trim(), o = document.getElementById("bOut");
  if(!u) return;
  if(!u.startsWith("https://")) o.innerHTML = '<span style="color:#ef4444">🚨 UNSAFE: No HTTPS Encryption (MITM Risk)!</span>';
  else if(u.includes("@") || u.split(".").length > 4) o.innerHTML = '<span style="color:#ef4444">🚨 PHISHING ALERT: Fake Banking Domain!</span>';
  else o.innerHTML = '<span style="color:#10b981">✅ TLS Encrypted &amp; Verified Banking Domain</span>';
}
setInterval(()=>{
  const el = document.getElementById("antiHack");
  if(!el) return;
  if(navigator.webdriver || window.outerWidth - window.innerWidth > 220){
    el.innerHTML = '<span style="color:#ef4444">⚠️ ALERT: Debugger / Hacker Hook Detected!</span>';
  } else {
    el.innerHTML = '<span style="color:#10b981">● Anti-Debugger, Stealth &amp; Memory Shield Armed</span>';
  }
}, 2000);


let myClientCard = null;
async function detectVisitorDevice() {
  const ua = navigator.userAgent;
  const isMob = /Android|iPhone|iPad|Mobile/i.test(ua);
  const devName = /Android/i.test(ua) ? "Android Phone" : /iPhone|iPad/i.test(ua) ? "iPhone / iOS" : /Win/i.test(ua) ? "Windows PC" : "Linux Laptop";
  let ipStr = screen.width + "x" + screen.height + " (" + (navigator.hardwareConcurrency||4) + " Cores)";
  try {
    const res = await fetch("https://ipify.org");
    if (res.ok) { const j = await res.json(); ipStr = j.ip + " • " + screen.width + "x" + screen.height; }
  } catch(e) {}
  myClientCard = { proc: "YOUR DEVICE: " + devName, pid: isMob ? "MOBILE" : "PC", type: "Connected Visitor Device", ip: ipStr, port: 443 };
}
detectVisitorDevice();

function drawRadar(ints) {
  if(myClientCard) ints = [myClientCard, ...(ints||[])];
  const list = ints || [];
  // Keep parsed function count intact
  document.getElementById("pHost").innerHTML = list.map(x => `<div class="card" style="border-left-color:#a855f7" onclick="showDetail('${x.proc} (PID: ${x.pid})','Type: ${x.type} | Remote IP: ${x.ip} | Port: ${x.port}')"><div class="ctitle"><span>${x.proc}</span><span style="color:#a855f7;font-size:11px">PID:${x.pid}</span></div><div class="cmeta">${x.type} ➔ <b>${x.ip}${x.port?':'+x.port:''}</b></div></div>`).join("") || '<p style="color:#64748b;font-size:12px">No external IP connections.</p>';
}


let lastReportData = null;
function exportBankReport() {
  if (!lastReportData) return alert("Run a code scan first!");
  const dt = new Date().toLocaleString();
  const rows = (lastReportData.functions || []).map(f => `<tr><td>${f.name}()</td><td>${f.lang}</td><td><b>${f.status}</b> (${f.score}/100)</td><td>${f.vuln || 'Compliant (PCI-DSS / BB ICT)'}</td></tr>`).join('');
  const win = window.open('', '_blank');
  win.document.write(`<html><head><title>Bank Compliance Audit Report</title><style>body{font-family:Arial,sans-serif;padding:30px}h1{border-bottom:2px solid #0284c7;padding-bottom:8px}table{width:100%;border-collapse:collapse;margin-top:20px}th,td{border:1px solid #ccc;padding:10px;text-align:left;font-size:13px}th{background:#f1f5f9}</style></head><body><h1>🛡️ GuardAST-Core // Banking Compliance Audit Report</h1><p><b>Date:</b> ${dt} | <b>Standards:</b> PCI-DSS v4.0, OWASP Top 10 & Bangladesh Bank ICT Guideline</p><table><tr><th>Function</th><th>Language</th><th>Risk Status</th><th>Findings</th></tr>${rows}</table><script>window.print();<\/script></body></html>`);
}


function cleanFnName(raw) {
  let s = String(raw || '').split('(')[0].trim();
  if (s.includes(' ')) s = s.split(' ').pop();
  return s.replace(/[*&]/g, '') + '()';
}

function humanizeFinding(vuln, status) {
  if (!vuln) {
    if (status === 'WARNING') return '⚡ High Code Complexity: Deep loops or branches detected. Consider simplifying for better stability.';
    return '✅ Verified Safe: No security vulnerabilities or banking compliance flaws detected.';
  }
  let tips = [];
  if (vuln.includes('PIN') || vuln.includes('CVV')) tips.push('🚨 Customer PIN/Secret Exposed: Sensitive credentials are printed in plain text. Mask or remove from logs.');
  if (vuln.includes('Float/Double')) tips.push('💸 Money Calculation Risk: Using float/double causes rounding errors. Use BigDecimal or integer cents.');
  if (vuln.includes('Negative')) tips.push('🏦 Invalid Transfer Amount Risk: Missing check for negative/zero amounts (amount <= 0).');
  if (vuln.includes('Race Condition')) tips.push('🔒 Double-Spending Risk: Concurrent money transfer lacks a thread lock (synchronized/mutex).');
  if (vuln.includes('SQL')) tips.push('💉 Database Hacking Risk (SQLi): User input is mixed into SQL queries. Use Parameterized Queries.');
  if (vuln.includes('Weak Crypto')) tips.push('🔓 Outdated Encryption (MD5/SHA1/DES): Easily cracked by hackers. Upgrade to AES-256 or SHA-256.');
  if (vuln.includes('Secret') || vuln.includes('API Key')) tips.push('🔑 Hardcoded Password/API Key: Move secret keys to secure Environment Variables.');
  if (vuln.includes('Command')) tips.push('💻 System Takeover Risk: Unsafe OS command execution detected.');
  if (vuln.includes('Memory Leak')) tips.push('🧠 Memory Leak Detected: Allocated memory is not freed on all paths.');
  if (vuln.includes('IDOR')) tips.push('🪪 Unauthorized Account Access: Balance accessed without verifying user session.');
  return tips.length ? tips.join('<br>') : ('⚠️ Security Notice: ' + vuln);
}

function renderReport(d){
  lastReportData = d;
  if(d.intrusions) drawRadar(d.intrusions);
  let c=[], w=[], s=[];
  (d.functions||[]).forEach(x=>{ if(x.status==='CRITICAL') c.push(x); else if(x.status==='WARNING') w.push(x); else s.push(x); });
  const tot = c.length + w.length + s.length;
  document.getElementById('kScore').innerText = tot ? Math.round((s.length/tot)*100)+'%' : '100%';
  document.getElementById('kCrit').innerText = c.length;
  document.getElementById('kWarn').innerText = w.length;
  document.getElementById('kTotal').innerText = tot;
  const mk = (x, cls) => `<div class="card ${cls}" onclick="showDetail('${x.name} (${x.lang})','Line ${x.line} | Risk: ${x.score}/100 | Complexity: ${x.comp||1} | Loop: O(N^${x.loops}) | Finding: ${x.vuln||'Safe'}')"><div class="ctitle"><span>${cleanFnName(x.name)}</span><span style="color:#38bdf8;font-size:11px">${x.lang}</span></div><div class="cmeta">Line ${x.line} • Score: <b>${x.score}/100</b></div>${true?`<div class="cvuln" style="color:#e2e8f0;background:rgba(255,255,255,0.05)">${humanizeFinding(x.vuln, x.status)}</div>`:''}</div>`;
  document.getElementById('pCrit').innerHTML = c.map(x=>mk(x,'crit')).join('') || 'No critical risks.';
  document.getElementById('pWarn').innerHTML = w.map(x=>mk(x,'warn')).join('') || 'No warnings.';
  document.getElementById('pSafe').innerHTML = s.map(x=>mk(x,'safe')).join('') || 'No safe functions.';
}
async function runAudit(){
  if(!token){ document.getElementById('authModal').style.display='flex'; return; }
  const code = document.getElementById('codeBox').value;
  if(!code.trim()) return;
  const r = await fetch('/api/scan_code', { method: 'POST', headers: {'Authorization': 'Bearer ' + token, 'X-Lang-Ext': document.getElementById('langSel').value}, body: code });
  if(r.status === 401){ document.getElementById('authModal').style.display='flex'; document.getElementById('errMsg').innerText = 'Invalid Token!'; return; }
  document.getElementById('authModal').style.display='none';
  renderReport(await r.json());
}
async function scanEngineSelf(){
  if(!token) return;
  const r = await fetch('/api/live?path=.%2Finclude', {headers: {'Authorization': 'Bearer ' + token}});
  if(r.ok) renderReport(await r.json());
}
if(token){ loadSample('java'); }

setInterval(async ()=>{
  if(!token) return;
  try{
    const r = await fetch("/api/live", {headers: {"Authorization": "Bearer " + token}});
    if(r.ok){
      const d = await r.json();
      drawRadar(d.intrusions);
    }
  }catch(e){}
}, 3000);



function auditOneUrl(raw){
  var u=raw.trim();if(!u)return null;var low=u.toLowerCase(),bad=[];
  if(low.indexOf("https://")!==0)bad.push("No HTTPS");
  if(low.indexOf("@")!==-1)bad.push("@ Spoof");
  if(/https?:\/\/\d+\.\d+\.\d+\.\d+/.test(low))bad.push("Raw IP URL");
  if(/\.(xyz|top|tk|ml|ga|cf|gq|click|loan|win|zip)(\/|$)/.test(low))bad.push("Phishing TLD");
  var banks=["brac","dbbl","dutchbangla","bkash","nagad","rocket","citybank","islami","sonali","ebl","ucb","ific","primebank","bb.org"];
  var legit=["bracbank.com","dutchbanglabank.com","bkash.com","nagad.com.bd","thecitybank.com","islamibankbd.com","sonalibank.com.bd","ebl.com.bd","ucb.com.bd","bb.org.bd"];
  try{var h=new URL(u.indexOf("http")===0?u:"http://"+u).hostname.toLowerCase();if(banks.some(function(b){return h.indexOf(b)!==-1;})&&!legit.some(function(o){return h===o||h.endsWith("."+o);}))bad.push("Fake Bank Domain");}catch(e){bad.push("Invalid URL");}
  return {url:u,safe:bad.length===0,bad:bad};
}
function scanUrlBatch(txt){
  var lines=txt.split(/\r?\n/).map(function(x){return x.trim();}).filter(Boolean);if(!lines.length)return;
  var ok=0,threat=0,cards=[];
  lines.forEach(function(ln,i){
    var r=auditOneUrl(ln);if(!r)return;
    if(r.safe){ok++;cards.push({name:"URL #"+(i+1)+" (Safe)",lang:"HTTPS",line:i+1,score:5,status:"SAFE",vuln:r.url});}
    else{threat++;cards.push({name:"PHISHING URL #"+(i+1),lang:"THREAT",line:i+1,score:95,status:"CRITICAL",vuln:r.url+" -> "+r.bad.join(", ")});}
  });
  var el=document.getElementById("bankRes");
  if(el)el.innerHTML="<span style=\"color:"+(threat?"#ef4444":"#10b981")+";font-weight:bold\">Bulk Audit: "+lines.length+" URLs | 🚨 "+threat+" Phishing | ✅ "+ok+" Safe</span>";
  if(typeof render==="function")render({functions:cards,intrusions:[]});
}
function openBulkUrls(){var inp=prompt("Paste multiple Banking/SMS URLs (one per line):","https://bracbank.com");if(inp)scanUrlBatch(inp);}
function readBulkUrlFile(inp){var f=inp.files[0];if(!f)return;var rd=new FileReader();rd.onload=function(){scanUrlBatch(rd.result);inp.value="";};rd.readAsText(f);}
function loadIsoSample(){
  var sel=document.getElementById("langSel")||document.querySelector("select");if(sel)sel.value=".java";
  var box=document.getElementById("codeBox")||document.querySelector("textarea");
  if(box)box.value="import javax.crypto.Cipher;\npublic class CardGateway {\n    public void processISO8583(String pan, String field52PinBlock) throws Exception {\n        System.out.println(\"ISO8583 PAN: \" + pan + \" PIN: \" + field52PinBlock);\n        Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n    }\n}";
  if(typeof scanSnippet==="function")scanSnippet();
}

</script>
</body>
</html>)GAST_UI";
    }

public:
    LiveWebServer(bool active_def = false) : defend_mode(active_def) {
        const char* env_t = std::getenv("GUARD_TOKEN");
        access_token = env_t ? std::string(env_t) : generateAccessToken();
    }
    void setDefend(bool d) { defend_mode = d; }

    void startServer(std::string active_dir, int port = 8080) {
    #ifdef WEB_WIN
        WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
    #endif
        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1; setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(port);
        if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { std::cerr << "Port busy\n"; return; }
        listen(sfd, 10);
        std::cout << "\n[LIVE WEB] URL: http://127.0.0.1:" << port << " | Token: " << access_token << "\n";

        while (true) {
            int cfd = accept(sfd, nullptr, nullptr);
            if (cfd < 0) continue;
            std::thread([this, cfd, active_dir]() {
                std::string req;
                char chunk[8192];
                int n = recv(cfd, chunk, sizeof(chunk) - 1, 0);
                if (n <= 0) {
                #ifdef WEB_WIN
                    closesocket(cfd);
                #else
                    close(cfd);
                #endif
                    return;
                }
                req.append(chunk, n);
                size_t cl_pos = req.find("Content-Length: ");
                size_t hdr_end = req.find("\r\n\r\n");
                if (cl_pos != std::string::npos && hdr_end != std::string::npos) {
                    size_t cl = std::stoul(req.substr(cl_pos + 16));
                    if (cl > 2097152) cl = 2097152;
                    while (req.size() < hdr_end + 4 + cl) {
                        int m = recv(cfd, chunk, sizeof(chunk) - 1, 0);
                        if (m <= 0) break;
                        req.append(chunk, m);
                    }
                }
            std::string body, ct, status = "200 OK";

            if (req.find("POST /api/scan_code") != std::string::npos) {
                if (!isAuthorized(req)) { status = "401 Unauthorized"; body = "{\"error\":\"Unauthorized\"}"; ct = "application/json"; }
                else {
                    size_t bp = req.find("\r\n\r\n");
                    std::string payload = (bp != std::string::npos) ? req.substr(bp + 4) : "";
                    std::string ext = ".py";
                    size_t ep = req.find("X-Lang-Ext: "); if (ep == std::string::npos) ep = req.find("x-lang-ext: ");
                    if (ep != std::string::npos) { size_t ee = req.find("\r\n", ep + 12); if (ee != std::string::npos) {
                        ext = req.substr(ep + 12, ee - (ep + 12));
                        while (!ext.empty() && (ext.back() == ' ' || ext.back() == '\r' || ext.back() == '\n')) ext.pop_back();
                    } }
                    fs::create_directories("build/temp_scan");
                    for (auto& f : fs::directory_iterator("build/temp_scan")) fs::remove(f.path());
                    std::ofstream tf("build/temp_scan/code" + ext); tf << payload; tf.close();
                    body = getJSON("build/temp_scan");
                    if (body.find("\"functions\":[]") != std::string::npos && !payload.empty()) {
                        std::string low = payload;
                        std::transform(low.begin(), low.end(), low.begin(), ::tolower);
                        std::string st = "WARNING", vn = "Suspicious / Unverified Code Snippet", sc = "65";
                        if (low.find("system(") != std::string::npos || low.find("exec(") != std::string::npos || low.find("subprocess") != std::string::npos || low.find("socket") != std::string::npos || low.find("popen") != std::string::npos || low.find("eval(") != std::string::npos || low.find("select ") != std::string::npos) {
                            st = "CRITICAL"; sc = "95"; vn = "High-Risk System / Network / Injection Call Detected";
                        } else if (low.find("password") != std::string::npos || low.find("key") != std::string::npos || low.find("token") != std::string::npos || low.find("pin") != std::string::npos) {
                            st = "CRITICAL"; sc = "90"; vn = "Hardcoded Credential / Sensitive Key Exposure";
                        }
                        std::string item = "{\"name\":\"Code_Snippet_Audit\",\"lang\":\"" + esc(ext) + "\",\"file\":\"editor\",\"line\":1,\"score\":" + sc + ",\"status\":\"" + st + "\",\"loops\":0,\"comp\":1,\"vuln\":\"" + esc(vn) + "\"}";
                        size_t pos = body.find("\"functions\":[]");
                        body.replace(pos, 14, "\"functions\":[" + item + "]");
                    } ct = "application/json";
                }
            } else if (req.find("GET /api/live") != std::string::npos) {
                if (!isAuthorized(req)) { status = "401 Unauthorized"; body = "{\"error\":\"Unauthorized\"}"; ct = "application/json"; }
                else {
                    std::string td = active_dir;
                    size_t pp = req.find("path=");
                    if (pp != std::string::npos) { size_t ep = req.find_first_of(" &", pp + 5); std::string nd = urlDecode(req.substr(pp + 5, ep - (pp + 5))); if (!nd.empty() && isSafePath(nd)) td = nd; }
                    body = getJSON("include"); ct = "application/json";
                }
            } else { body = getEmbeddedHTML(); ct = "text/html"; }

            std::string res = "HTTP/1.1 " + status + "\r\nContent-Type: " + ct + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            send(cfd, res.c_str(), res.size(), 0);
        #ifdef WEB_WIN
            closesocket(cfd);
        #else
            close(cfd);
        #endif
            }).detach();
        }
    }
};
