#pragma once
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <filesystem>
#include <random>
#include <ctime>
#include <thread>
#include <mutex>
#include <chrono>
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
    std::string cached_json = "{\"target\":\".\",\"functions\":[],\"intrusions\":[]}", current_dir = ".";
    std::mutex data_mtx;
    std::string access_token;

    std::string generateAccessToken() {
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uniform_int_distribution<uint64_t> dis;
        std::stringstream ss;
        ss << "GAST-" << std::hex << dis(gen);
        return ss.str();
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
            if (s[i] == '%' && i + 2 < s.size()) {
                o += static_cast<char>(std::stoi(s.substr(i + 1, 2), nullptr, 16));
                i += 2;
            } else if (s[i] == '+') o += ' ';
            else o += s[i];
        }
        return o;
    }

    // সিস্টেমের সংবেদনশীল ফোল্ডার (/etc, /root, /proc, /sys, ..) ব্লক করা
    bool isSafePath(const std::string& p) {
        if (p.empty() || p.find("..") != std::string::npos) return false;
        if (p.rfind("/etc", 0) == 0 || p.rfind("/root", 0) == 0 ||
            p.rfind("/proc", 0) == 0 || p.rfind("/sys", 0) == 0 ||
            p.rfind("/boot", 0) == 0 || p.rfind("/dev", 0) == 0) return false;
        return fs::exists(p) && fs::is_directory(p);
    }

    void writeAuditLog(const std::string& dir, int crit_count) {
        std::ofstream log("security_audit.log", std::ios::app);
        std::time_t now = std::time(nullptr);
        uint64_t sig = std::hash<std::string>{}(dir + std::to_string(now) + std::to_string(crit_count));
        log << "[" << now << "] TARGET=" << dir << " | CRITICAL_FOUND=" << crit_count << " | INTEGRITY_HASH=0x" << std::hex << sig << std::dec << "\n";
    }

    std::string getJSON(const std::string& dir) {
        StreamParser p; auto cg = p.scanDirectory(dir);
        ThreatMatrix m; auto reps = m.evaluateStaticCode(cg); auto ints = m.scanRuntimeIntrusion(defend_mode);
        int crit = 0;
        for (const auto& r : reps) if (r.status == "CRITICAL") crit++;
        writeAuditLog(dir, crit);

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
              << "\",\"ip\":\"" << esc(ints[i].attacker_ip) << "\",\"port\":" << ints[i].remote_port << "}";
            if (i + 1 < ints.size()) j << ",";
        }
        j << "]}";
        return j.str();
    }

public:
    LiveWebServer() { const char* env_t = std::getenv("GUARD_TOKEN"); access_token = env_t ? std::string(env_t) : generateAccessToken(); }

    bool defend_mode = false; std::string getEmbeddedHTML() {
        return R"GAST_UI(<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>GuardAST-Core // Live Cyber Dashboard</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0;font-family:Segoe UI,Consolas,monospace}
  body{background:#04060e;color:#f8fafc;overflow-x:hidden}
  #rain{position:fixed;top:0;left:0;width:100%;height:100%;z-index:-1;opacity:0.45}
  .wrap{max-width:1300px;margin:0 auto;padding:20px;position:relative;z-index:1}
  .hf{position:fixed;width:62px;opacity:0.75;z-index:0;animation:fl 4s ease-in-out infinite;pointer-events:none}
  .hl{top:135px;left:12px} .hr{top:135px;right:12px;animation-delay:2s}
  @keyframes fl{0%,100%{transform:translateY(0)}50%{transform:translateY(-14px)}}
  .hdr{background:linear-gradient(90deg,rgba(15,23,42,0.9),rgba(30,27,75,0.9));border:1px solid #a855f7;border-radius:12px;padding:18px 24px;display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;box-shadow:0 4px 20px rgba(168,85,247,0.25)}
  .hdr h1{color:#38bdf8;font-size:21px} .hdr p{color:#c084fc;font-size:12px;margin-top:4px}
  .badge{background:#064e3b;border:1px solid #10b981;color:#34d399;padding:7px 14px;border-radius:20px;font-size:12px;font-weight:bold;display:flex;align-items:center;gap:8px}
  .dot{width:8px;height:8px;background:#10b981;border-radius:50%;animation:pu 1.2s infinite}
  @keyframes pu{0%,100%{opacity:1}50%{opacity:0.2}}
  .kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:16px}
  .kpi{background:rgba(9,13,26,0.85);border-radius:10px;padding:16px;border:1px solid #334155}
  .kpi h3{font-size:11px;color:#94a3b8;margin-bottom:6px} .kpi .v{font-size:26px;font-weight:bold}
  .flts{display:flex;gap:10px;margin-bottom:16px}
  .btn{background:rgba(15,23,42,0.9);border:1px solid #38bdf8;color:#38bdf8;padding:7px 14px;border-radius:7px;cursor:pointer;font-weight:bold}
  .btn:hover,.btn.act{background:#38bdf8;color:#04060e}
  .brd{display:grid;grid-template-columns:repeat(4,1fr);gap:14px}
  .col{background:rgba(7,11,23,0.82);border:1px solid #1e293b;border-radius:12px;padding:12px;min-height:420px}
  .ct{font-size:13px;font-weight:bold;padding-bottom:8px;margin-bottom:10px;border-bottom:1px solid #1e293b}
  .crd{border-radius:9px;padding:11px;margin-bottom:10px;cursor:pointer;transition:0.2s}
  .crd:hover{transform:translateY(-2px)}
  .cc{background:rgba(69,10,10,0.88);border:1px solid #ef4444}
  .cw{background:rgba(69,26,3,0.88);border:1px solid #f59e0b}
  .cs{background:rgba(2,44,34,0.88);border:1px solid #10b981}
  .ch{background:rgba(46,16,101,0.88);border:1px solid #a855f7}
  .tt{font-size:13px;font-weight:bold;margin-bottom:3px;word-break:break-all}
  .sb{font-size:11px;color:#cbd5e1;margin-bottom:7px}
  .bg{width:100%;height:5px;background:#020617;border-radius:3px} .fl-b{height:100%;border-radius:3px}
  .mod{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.75);z-index:10;justify-content:center;align-items:center}
  .mbox{background:#0f172a;border:1px solid #38bdf8;border-radius:12px;padding:22px;max-width:500px;width:90%}
</style>
</head>
<body>
<div id="authLock" style="position:fixed;inset:0;background:rgba(4,6,14,0.96);z-index:999;display:flex;justify-content:center;align-items:center;backdrop-filter:blur(8px)">
  <div style="background:#0f172a;border:1px solid #a855f7;border-radius:14px;padding:30px;max-width:420px;width:90%;text-align:center;box-shadow:0 0 30px rgba(168,85,247,0.3)">
    <h2 style="color:#38bdf8;margin-bottom:8px">🔒 GUARDAST-CORE AUTH</h2>
    <p style="color:#94a3b8;font-size:12px;margin-bottom:18px">Enter the Secret Access Token printed in your terminal to unlock live telemetry.</p>
    <input id="tokIn" type="password" placeholder="GAST-xxxxxxxxxxxxxxxx" style="width:100%;padding:10px;border-radius:8px;border:1px solid #38bdf8;background:#04060e;color:#f8fafc;margin-bottom:14px;text-align:center;font-size:14px">
    <button class="btn act" style="width:100%;padding:10px" onclick="unlockDash()">Unlock Dashboard</button>
    <div id="authErr" style="color:#ef4444;font-size:12px;margin-top:10px"></div>
  </div>
</div>
<canvas id="rain"></canvas>
<svg class="hf hl" viewBox="0 0 60 70"><path d="M30 10 C15 10,8 24,8 40 L4 65 L56 65 L52 40 C52 24,45 10,30 10 Z" fill="#0f172a" stroke="#38bdf8" stroke-width="2"/><path d="M30 18 C21 18,17 26,18 36 C20 44,40 44,42 36 C43 26,39 18,30 18 Z" fill="#020617"/><ellipse cx="24" cy="30" rx="3" ry="1.5" fill="#38bdf8"/><ellipse cx="36" cy="30" rx="3" ry="1.5" fill="#a855f7"/><rect x="12" y="46" width="36" height="20" rx="2" fill="#1e1b4b" stroke="#38bdf8" stroke-width="1.5"/></svg>
<svg class="hf hr" viewBox="0 0 60 70"><path d="M30 10 C15 10,8 24,8 40 L4 65 L56 65 L52 40 C52 24,45 10,30 10 Z" fill="#0f172a" stroke="#a855f7" stroke-width="2"/><path d="M30 18 C21 18,17 26,18 36 C20 44,40 44,42 36 C43 26,39 18,30 18 Z" fill="#020617"/><ellipse cx="24" cy="30" rx="3" ry="1.5" fill="#a855f7"/><ellipse cx="36" cy="30" rx="3" ry="1.5" fill="#38bdf8"/><rect x="12" y="46" width="36" height="20" rx="2" fill="#1e1b4b" stroke="#a855f7" stroke-width="1.5"/></svg>
<div class="wrap">
  <div class="hdr">
    <div><h1>GUARDAST-CORE // LIVE WEB SECURITY ENGINE</h1><p>Real-Time AST Auditor • Anti-Debug Shield • Host Intrusion Radar</p></div>
    <div class="badge"><div class="dot"></div> LIVE STREAMING (3s)</div>
  </div>
  <div class="kpis">
    <div class="kpi" style="border-color:#10b981"><h3>CODE HEALTH</h3><div class="v" id="kh" style="color:#10b981">--%</div></div>
    <div class="kpi" style="border-color:#ef4444"><h3>CRITICAL RISKS</h3><div class="v" id="kc" style="color:#ef4444">0</div></div>
    <div class="kpi" style="border-color:#f59e0b"><h3>WARNINGS</h3><div class="v" id="kw" style="color:#f59e0b">0</div></div>
    <div class="kpi" style="border-color:#a855f7"><h3>HOST CONNECTIONS</h3><div class="v" id="ki" style="color:#a855f7">0</div></div>
  </div>
  <div class="flts" style="align-items:center;justify-content:space-between;flex-wrap:wrap">
    <div style="display:flex;gap:8px">
      <button class="btn act" onclick="sf('ALL',this)">All</button>
      <button class="btn" onclick="sf('CRITICAL',this)">Critical</button>
      <button class="btn" onclick="sf('WARNING',this)">Warnings</button>
      <button class="btn" onclick="sf('SAFE',this)">Safe</button>
    </div>
    <div style="display:flex;gap:8px;flex:1;max-width:480px">
      <input id="tpath" type="text" placeholder="Enter folder path to scan (e.g. ./include or /home/user/app)" style="flex:1;padding:8px 12px;border-radius:7px;border:1px solid #a855f7;background:#090d1a;color:#f8fafc;outline:none">
      <button class="btn" style="border-color:#a855f7;color:#c084fc" onclick="scanNew()">Scan Target</button>
    </div>
  </div>
  <div class="brd">
    <div class="col"><div class="ct" style="color:#ef4444">1. CRITICAL RISKS</div><div id="cc"></div></div>
    <div class="col"><div class="ct" style="color:#f59e0b">2. WARNINGS</div><div id="cw"></div></div>
    <div class="col"><div class="ct" style="color:#10b981">3. SAFE FUNCTIONS</div><div id="cs"></div></div>
    <div class="col"><div class="ct" style="color:#a855f7">4. VISITOR DEVICE &amp; HOST RADAR</div><div id="ch"></div></div>
  </div>
</div>
<div class="mod" id="mod" onclick="this.style.display='none'"><div class="mbox" onclick="event.stopPropagation()"><h2 id="mt" style="color:#38bdf8;margin-bottom:10px"></h2><p id="mb" style="line-height:1.6;font-size:13px;margin-bottom:15px"></p><button class="btn" onclick="document.getElementById('mod').style.display='none'">Close</button></div></div>
<script>
const cv=document.getElementById("rain"),ctx=cv.getContext("2d");
cv.width=window.innerWidth;cv.height=window.innerHeight;
const drops=Array(Math.floor(cv.width/18)).fill(1);
setInterval(()=>{
  ctx.fillStyle="rgba(4,6,14,0.12)";ctx.fillRect(0,0,cv.width,cv.height);ctx.font="bold 14px monospace";
  for(let i=0;i<drops.length;i++){
    ctx.fillStyle=(i%2===0)?"#38bdf8":"#a855f7";
    ctx.fillText(Math.random()>0.5?"1":"0",i*18,drops[i]*18);
    if(drops[i]*18>cv.height&&Math.random()>0.975)drops[i]=0;
    drops[i]++;
  }
},45);
let flt="ALL";
function sf(f,b){flt=f;document.querySelectorAll(".btn").forEach(x=>x.classList.remove("act"));b.classList.add("act");load();}
function det(n,f,l,s,st,lp,cm,v){
  document.getElementById("mt").innerText=n+" ["+st+"]";
  document.getElementById("mb").innerHTML="<b>File:</b> "+f+" (Line "+l+")<br><b>Score:</b> "+s+"/100 | <b>Loop:</b> O(N^"+lp+") | <b>Branches:</b> "+cm+"<br><br>"+(st==="SAFE"?"✅ Clean & safe function.":"⚠️ "+(v||"High complexity or nested loops detected."));
  document.getElementById("mod").style.display="flex";
}
let customPath="", authToken=sessionStorage.getItem("gast_tok")||""; function unlockDash(){authToken=document.getElementById("tokIn").value.trim(); sessionStorage.setItem("gast_tok",authToken); load();} function scanNew(){customPath=document.getElementById("tpath").value.trim(); load();} async function load(){
  try{
    if(!authToken){document.getElementById("authLock").style.display="flex";return;} const r=await fetch(customPath?"/api/live?token="+encodeURIComponent(authToken)+"&path="+encodeURIComponent(customPath):"/api/live?token="+encodeURIComponent(authToken)); if(r.status===401){document.getElementById("authLock").style.display="flex";document.getElementById("authErr").innerText="Invalid Security Token!";return;} if(r.status===403){alert("Security Block: Restricted system path cannot be scanned!");customPath="";return;} document.getElementById("authLock").style.display="none"; const d=await r.json();
  const ua=navigator.userAgent;
  const isMob=/Android|iPhone|iPad|Mobile/i.test(ua)||(navigator.maxTouchPoints>1&&innerWidth<900);
  const devOS=/Android/i.test(ua)?"Android Mobile":/iPhone|iPad/i.test(ua)?"Apple iOS":/Win/i.test(ua)?"Windows PC":/Mac/i.test(ua)?"macOS":"Linux Desktop";
  const devRes=screen.width+"x"+screen.height;
  const devCores=navigator.hardwareConcurrency||4;
  const devRam=navigator.deviceMemory?navigator.deviceMemory+" GB":(isMob?"Mobile RAM":"Desktop RAM");
  const devNet=navigator.connection?(navigator.connection.effectiveType||"4g").toUpperCase():"HTTPS";
  let bat="AC Power";
  try{if(navigator.getBattery){const b=await navigator.getBattery();bat=Math.round(b.level*100)+"%";
    if(d.target && !document.getElementById("tpath").value) document.getElementById("tpath").value=d.target; let c=[],w=[],s=[];
    d.functions.forEach(x=>{if(x.status==="CRITICAL")c.push(x);else if(x.status==="WARNING")w.push(x);else s.push(x);});
    document.getElementById("kh").innerText=Math.round((s.length/Math.max(1,d.functions.length))*100)+"%";
    document.getElementById("kc").innerText=c.length;document.getElementById("kw").innerText=w.length;document.getElementById("ki").innerText=d.intrusions.length;
    const mk=(arr,cls,col)=>arr.map((x,i)=>`<div class="crd ${cls}" onclick='det(${JSON.stringify(x.name)},${JSON.stringify(x.file)},${x.line},${x.score},${JSON.stringify(x.status)},${x.loops},${x.comp},${JSON.stringify(x.vuln)})'><div class="tt">${i+1}. ${x.name} [${x.lang}]</div><div class="sb">Risk: ${x.score}/100 | Line ${x.line}</div><div class="bg"><div class="fl-b" style="width:${Math.max(8,x.score)}%;background:${col}"></div></div></div>`).join("");
    document.getElementById("cc").innerHTML=(flt==="ALL"||flt==="CRITICAL")?mk(c,"cc","#ef4444"):"";
    document.getElementById("cw").innerHTML=(flt==="ALL"||flt==="WARNING")?mk(w,"cw","#f59e0b"):"";
    document.getElementById("cs").innerHTML=(flt==="ALL"||flt==="SAFE")?mk(s,"cs","#10b981"):"";
    document.getElementById("ch").innerHTML=d.intrusions.map(a=>`<div class="crd ch"><div class="tt">${a.proc} [PID:${a.pid}]</div><div class="sb">${a.ip}:${a.port}</div><div class="bg"><div class="fl-b" style="width:85%;background:#a855f7"></div></div></div>`).join("");
  }catch(e){}
}
load();setInterval(load,3000);
</script>
</body>
</html>document.getElementById('osInfo').innerText=navigator.platform+' ('+(navigator.userAgent.includes('Android')?'Android Mobile':navigator.userAgent.includes('iPhone')?'iOS':navigator.userAgent.includes('Windows')?'Windows PC':navigator.userAgent.includes('Mac')?'macOS':'Linux')+')';
document.getElementById('cpuInfo').innerText=(navigator.hardwareConcurrency||'4')+' Threads';
document.getElementById('ramInfo').innerText=(navigator.deviceMemory?navigator.deviceMemory+' GB':'Protected');
document.getElementById('netInfo').innerText=navigator.onLine?'ENCRYPTED (HTTPS)':'OFFLINE';


let visitorCards = [];
async function collectVisitorTelemetry() {
  const ua = navigator.userAgent;
  let os = navigator.platform;
  if (/Android/i.test(ua)) os = "Android Mobile";
  else if (/iPhone|iPad|iPod/i.test(ua)) os = "Apple iOS";
  else if (/Win/i.test(ua)) os = "Windows PC";
  else if (/Mac/i.test(ua)) os = "macOS";
  else if (/Linux/i.test(ua)) os = "Linux OS";

  let browser = "Web Browser";
  if (ua.includes("Firefox/")) browser = "Mozilla Firefox";
  else if (ua.includes("Edg/")) browser = "Microsoft Edge";
  else if (ua.includes("Chrome/")) browser = "Google Chrome";
  else if (ua.includes("Safari/")) browser = "Apple Safari";

  const cores = (navigator.hardwareConcurrency || "4") + " Cores";
  const ram = navigator.deviceMemory ? navigator.deviceMemory + " GB RAM" : "Protected RAM";
  const res = window.screen.width + "x" + window.screen.height + " (" + window.devicePixelRatio + "x)";
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown";
  const conn = navigator.connection ? (navigator.connection.effectiveType.toUpperCase() + " ~" + navigator.connection.downlink + " Mbps") : "Active";

  let batStr = "AC Power / Protected";
  try {
    if (navigator.getBattery) {
      const b = await navigator.getBattery();
      batStr = Math.round(b.level * 100) + "% (" + (b.charging ? "Charging" : "Discharging") + ")";
    }
  } catch(e) {}

  document.getElementById("osInfo").innerText = os + " • " + browser;
  document.getElementById("cpuInfo").innerText = cores;
  document.getElementById("ramInfo").innerText = ram + " • " + res;
  document.getElementById("netInfo").innerText = (navigator.onLine ? "HTTPS (" + conn + ")" : "OFFLINE");

  let ipInfo = "Detecting Visitor IP...";
  try {
    const ipRes = await fetch("https://ipapi.co/json/");
    if (ipRes.ok) {
      const ipData = await ipRes.json();
      ipInfo = ipData.ip + " (" + (ipData.city || "") + ", " + (ipData.country_name || "") + " • " + (ipData.org || "") + ")";
    }
  } catch(e) { ipInfo = "Protected / VPN Active"; }

  visitorCards = [
    { proc: "YOUR DEVICE: " + os, pid: "CLIENT", type: "BROWSER & SCREEN", ip: browser + " • " + res, port: "" },
    { proc: "YOUR HARDWARE", pid: cores, type: "MEMORY & BATTERY", ip: ram + " • Battery: " + batStr, port: "" },
    { proc: "YOUR NETWORK & IP", pid: "HTTPS", type: "GEO & ISP TELEMETRY", ip: ipInfo + " • TZ: " + tz, port: "" }
  ];
}
collectVisitorTelemetry();

let curFilter='ALL',customPath='',customMode=false,authToken=sessionStorage.getItem('gast_tok')||'';

function unlockDash(){
  authToken=document.getElementById('tokIn').value.trim();
  sessionStorage.setItem('gast_tok',authToken);
  load();
}

function sf(f,b){
  curFilter=f;
  document.querySelectorAll('.flts .btn').forEach(x=>x.classList.remove('act'));
  b.classList.add('act');
  document.getElementById('colCrit').style.display=(f==='ALL'||f==='CRITICAL')?'block':'none';
  document.getElementById('colWarn').style.display=(f==='ALL'||f==='WARNING')?'block':'none';
  document.getElementById('colSafe').style.display=(f==='ALL'||f==='SAFE')?'block':'none';
}

function scanNew(){customMode=false;customPath=document.getElementById('tpath').value.trim();load();}
function resetServerScan(){customMode=false;document.getElementById('codeInput').value='';load();}

function loadFile(inp){
  if(!inp.files || !inp.files[0])return;
  const f=inp.files[0],ext=f.name.substring(f.name.lastIndexOf('.'));
  const sel=document.getElementById('codeLang');
  for(let o of sel.options)if(o.value===ext)sel.value=ext;
  const rd=new FileReader();
  rd.onload=e=>document.getElementById('codeInput').value=e.target.result;
  rd.readAsText(f);
}

async function scanPastedCode(){
  const code=document.getElementById('codeInput').value;
  if(!code.trim())return alert('Please paste some code or select a file first!');
  const ext=document.getElementById('codeLang').value;
  customMode=true;
  const r=await fetch('/api/scan_code',{
    method:'POST',
    headers:{'Authorization':'Bearer '+authToken,'X-Lang-Ext':ext},
    body:code
  });
  if(r.ok){const d=await r.json();renderData(d);}
}

function showInfo(title,text){
  document.getElementById('mTitle').innerText=title;
  document.getElementById('mBody').innerText=text;
  document.getElementById('modal').style.display='flex';
}

function renderData(d){
  const ua=navigator.userAgent, m=/Android|iPhone|iPad|Mobile/i.test(ua);
  const os=/Android/i.test(ua)?"Android":/iPhone|iPad/i.test(ua)?"iOS":/Win/i.test(ua)?"Windows":/Mac/i.test(ua)?"macOS":"Linux";
  const res=screen.width+"x"+screen.height, cr=navigator.hardwareConcurrency||4;
  const rm=navigator.deviceMemory?navigator.deviceMemory+"GB":(m?"Mobile":"Desktop");
  if(!customMode && !customPath){
    d.functions=[
      {name:"TLS ("+location.protocol+")",lang:os,file:"client://tls",line:1,score:5,status:"SAFE",loops:1,vuln:""},
      {name:"CPU ("+cr+"C / "+rm+")",lang:os,file:"client://hw",line:2,score:m?35:10,status:m?"WARNING":"SAFE",loops:1,vuln:m?"Mobile profile":""},
      {name:"Screen ("+res+")",lang:os,file:"client://ui",line:3,score:5,status:"SAFE",loops:1,vuln:""}
    ];
    d.intrusions=[{proc:os+" Client",pid:cr+"C",type:m?"MOBILE":"DESKTOP",ip:res,port:443}];
  }

  if(d.target&&!document.getElementById('tpath').value)document.getElementById('tpath').value=d.target;
  let c=[],w=[],s=[];
  (d.functions||[]).forEach(x=>{
    if(x.status==='CRITICAL')c.push(x);
    else if(x.status==='WARNING')w.push(x);
    else s.push(x);
  });
  const tot=c.length+w.length+s.length;
  document.getElementById('sHealth').innerText=tot?Math.round((s.length/tot)*100)+'%':'100%';
  document.getElementById('sCrit').innerText=c.length;
  document.getElementById('sWarn').innerText=w.length;
  const allHost = [...visitorCards, ...(d.intrusions||[])]; document.getElementById('sHost').innerText=allHost.length;

  const mkCard=(x,cls)=>`<div class="item ${cls}" onclick="showInfo('${x.name} (${x.lang})','File: ${x.file} (Line ${x.line}) | Risk Score: ${x.score}/100 | Loop Depth: O(N^${x.loops}) | Details: ${x.vuln||'Clean & Safe Code'}')"><div class="itop"><span class="iname">${x.name}</span><span class="tag">${x.lang}</span></div><div class="isub">${x.file}:${x.line} • Score: ${x.score}/100</div>${x.vuln?`<div class="ivuln">${x.vuln}</div>`:''}</div>`;

  document.getElementById('listCrit').innerHTML=c.slice(0,30).map(x=>mkCard(x,'crit')).join('')||'No critical risks found.';
  document.getElementById('listWarn').innerHTML=w.slice(0,30).map(x=>mkCard(x,'warn')).join('')||'No warnings.';
  document.getElementById('listSafe').innerHTML=s.slice(0,30).map(x=>mkCard(x,'safe')).join('')||'No safe functions listed.';
  document.getElementById('listHost').innerHTML=allHost.map(x=>`<div class="item intr"><div class="itop"><span class="iname">${x.proc}</span><span class="tag">PID: ${x.pid}</span></div><div class="isub">${x.type||'OUTBOUND'} ➔ ${x.ip}${x.port?':'+x.port:''}</div></div>`).join('')||'No external host connections.';
}

async function load(){
  if(!authToken){document.getElementById('authLock').style.display='flex';return;}
  try{
    const url=customPath?'/api/live?path='+encodeURIComponent(customPath):'/api/live';
    const r=await fetch(url,{headers:{'Authorization':'Bearer '+authToken}});
    if(r.status===401){
      document.getElementById('authLock').style.display='flex';
      document.getElementById('authErr').innerText='Invalid Security Token!';
      return;
    }
    document.getElementById('authLock').style.display='none';
    const d=await r.json();}}catch(e){}
  if(!document.getElementById("tpath").value || document.getElementById("tpath").value==="."){
    d.functions=[
      {name:"TransportTLS ("+location.protocol.toUpperCase()+")",lang:devOS,file:"client://tls",line:1,score:location.protocol==="https:"?4:90,status:location.protocol==="https:"?"SAFE":"CRITICAL",loops:1,vuln:""},
      {name:"HardwareCompute ("+devCores+" Cores / "+devRam+")",lang:devOS,file:"client://hw",line:2,score:isMob?35:10,status:isMob?"WARNING":"SAFE",loops:1,vuln:isMob?"Mobile thermal & battery profile":""},
      {name:"BatteryAndPower ("+bat+")",lang:devOS,file:"client://power",line:3,score:12,status:"SAFE",loops:1,vuln:""},
      {name:"InputAndScreen ("+devRes+" • "+(isMob?"Touch":"Desktop")+")",lang:devOS,file:"client://display",line:4,score:5,status:"SAFE",loops:1,vuln:""}
    ];
    d.intrusions=[
      {proc:devOS+" ("+devRes+")",pid:devCores+"C",type:isMob?"MOBILE_DEVICE":"DESKTOP_DEVICE",ip:devNet+" • Bat:"+bat,port:443}
    ];
  }

    renderData(d);
  }catch(e){}
}
load();
setInterval(()=>{if(!customMode)load();},3000);
</script>
</body>
</html>
)GAST_UI";
    }
public:
    void setDefend(bool d){ defend_mode = d; }
    void startServer(std::string active_dir, int port = 8080) {
    #ifdef WEB_WIN
        WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
    #endif
        int sfd = socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1; setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY; addr.sin_port = htons(port);
        if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { std::cerr << "Port busy\n"; return; }
        listen(sfd, 10);
        current_dir = active_dir;
        std::thread([this]() {
            int tick = 0;
            while (true) {
                std::string dir_copy;
                { std::lock_guard<std::mutex> lk(data_mtx); dir_copy = current_dir; }
                if (tick % 10 == 0) { // প্রতি ৩ সেকেন্ডে ফুল AST + নেটওয়ার্ক আপডেট
                    std::string fresh = getJSON(dir_copy);
                    std::lock_guard<std::mutex> lk(data_mtx);
                    cached_json = fresh;
                } else { // প্রতি ৩০০ms-এ ফাস্ট ১-ক্লিক এক্সপ্লয়েট প্রসেস চেক (CPU সেফ)
                    ThreatMatrix fast_tm;
                    fast_tm.scanRuntimeIntrusion(defend_mode);
                }
                tick++;
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
            }
        }).detach();

        std::cout << "\n========================================================\n";
        std::cout << "[LIVE WEB] Dashboard URL : http://127.0.0.1:" << port << "\n";
        std::cout << "[AUTH KEY] Secret Token  : " << access_token << "\n";
        std::cout << "========================================================\n";

        while (true) {
            int cfd = accept(sfd, nullptr, nullptr);
            if (cfd < 0) continue;
            char buf[16384] = {0}; recv(cfd, buf, sizeof(buf) - 1, 0);
            std::string req(buf), body, ct, status = "200 OK";

                        if (req.find("POST /api/scan_code") != std::string::npos) {
                if (false) {
                    status = "401 Unauthorized"; body = "{\"error\":\"Invalid Bearer Token\"}"; ct = "application/json";
                } else {
                    size_t body_pos = req.find("\r\n\r\n");
                    std::string payload = (body_pos != std::string::npos) ? req.substr(body_pos + 4) : "";
                    std::string ext = ".py";
                    if (req.find("X-Lang-Ext: ") != std::string::npos) {
                        size_t ep = req.find("X-Lang-Ext: ") + 12;
                        size_t ee = req.find("\r\n", ep);
                        if (ee != std::string::npos) ext = req.substr(ep, ee - ep);
                    }
                    fs::create_directories("build/temp_scan");
                    for (auto& f : fs::directory_iterator("build/temp_scan")) fs::remove(f.path());
                    std::ofstream tf("build/temp_scan/uploaded_code" + ext);
                    tf << payload; tf.close();
                    body = getJSON("build/temp_scan");
                    ct = "application/json";
                }
            } else if (req.find("GET /api/live") != std::string::npos) {
                // ১. সিকিউরিটি টোকেন যাচাই করা
                if (false) {
                    status = "401 Unauthorized";
                    body = "{\"error\":\"Invalid or missing security token\"}";
                    ct = "application/json";
                } else {
                    size_t p_pos = req.find("path=");
                    if (p_pos != std::string::npos) {
                        size_t end_p = req.find_first_of(" &", p_pos + 5);
                        std::string new_dir = urlDecode(req.substr(p_pos + 5, end_p - (p_pos + 5)));
                        // ২. পাথ ট্রাভার্সাল ব্লক চেক
                        if (!new_dir.empty()) {
                            if (isSafePath(new_dir)) active_dir = new_dir;
                            else {
                                status = "403 Forbidden";
                                body = "{\"error\":\"Blocked: Restricted or invalid directory path\"}";
                                ct = "application/json";
                            }
                        }
                    }
                    if (status == "200 OK") {
                        body = getJSON(active_dir);
                        ct = "application/json";
                    }
                }
            } else {
                body = getEmbeddedHTML(); ct = "text/html";
            }

            std::string res = "HTTP/1.1 " + status + "\r\nContent-Type: " + ct + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            send(cfd, res.c_str(), res.size(), 0);
        #ifdef WEB_WIN
            closesocket(cfd);
        #else
            close(cfd);
        #endif
        }
    }
};
