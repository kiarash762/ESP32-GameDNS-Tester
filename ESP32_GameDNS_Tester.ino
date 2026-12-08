#include <WiFi.h>
#include <WebServer.h>
#include <lwip/sockets.h>
#include <fcntl.h>
#include <errno.h>
#include "dns_list.h"
#include "secrets.h"

const int LED_PIN = 2;

WebServer server(80);

enum GameMode {
  GAME_LOL_AUTH = 0,
  GAME_LOL_MAIN = 1,
  GAME_MLBB = 2,
  GAME_PUBG = 3,
  GAME_ALL = 4
};

struct GameTarget {
  const char* name;
  const char* shortName;
  const char* host;
  uint16_t tcpPort;
};

const GameTarget GAMES[4] = {
  {"League of Legends (Auth)", "LoL-Auth", "authenticate.riotgames.com", 443},
  {"League of Legends (Main)", "LoL",      "riotgames.com",              443},
  {"Mobile Legends",           "MLBB",     "api.mobilelegends.com",      443},
  {"PUBG Mobile",              "PUBG",     "pubgmobile.com",             443}
};

enum DnsStatus : uint8_t {
  ST_PENDING = 0,
  ST_OK = 1,
  ST_SINKHOLE = 2,
  ST_DNS_FAIL = 3,
  ST_TCP_FAIL = 4
};

struct TestResult {
  int16_t dnsMs;       // -1 if failed
  int16_t tcpMs;       // -1 if failed
  uint32_t resolvedIp; // IPv4 as uint32_t
  uint8_t status;      // DnsStatus
  uint8_t passedGames; // bitmask for GAME_ALL (bit 0=LoL, 1=MLBB, 2=PUBG)
};

TestResult results[DNS_COUNT];

bool scanning = false;
int scanIndex = 0;
GameMode currentMode = GAME_ALL;
int dnsTimeoutMs = 750;
int tcpTimeoutMs = 950;
bool irOnlyFilter = false;
uint16_t txIdCounter = 0x1234;

void resetResults() {
  for (int i = 0; i < DNS_COUNT; i++) {
    results[i].dnsMs = -1;
    results[i].tcpMs = -1;
    results[i].resolvedIp = 0;
    results[i].status = ST_PENDING;
    results[i].passedGames = 0;
  }
  scanIndex = 0;
}

bool isSinkholeIp(IPAddress ip) {
  if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0) return true;
  if (ip[0] == 127) return true;
  if (ip[0] == 10 && ip[1] == 10 && ip[2] == 34) return true; // IR DPI/DNS sinkhole
  return false;
}

int buildDnsQuery(uint8_t* buf, const char* host, uint16_t txId) {
  memset(buf, 0, 12);
  buf[0] = txId >> 8;
  buf[1] = txId & 0xFF;
  buf[2] = 0x01; // Standard query, Recursion Desired (RD=1)
  buf[5] = 0x01; // QDCOUNT = 1

  int pos = 12;
  const char* p = host;
  while (*p) {
    const char* dot = strchr(p, '.');
    int len = dot ? (dot - p) : strlen(p);
    buf[pos++] = (uint8_t)len;
    memcpy(buf + pos, p, len);
    pos += len;
    if (!dot) break;
    p = dot + 1;
  }
  buf[pos++] = 0x00; // End of QNAME
  buf[pos++] = 0x00; buf[pos++] = 0x01; // QTYPE = A (1)
  buf[pos++] = 0x00; buf[pos++] = 0x01; // QCLASS = IN (1)
  return pos;
}

int skipDnsName(const uint8_t* buf, int len, int pos) {
  int guard = 0;
  while (pos < len && guard++ < 64) {
    uint8_t c = buf[pos];
    if (c == 0) return pos + 1;
    if ((c & 0xC0) == 0xC0) return pos + 2; // Compression pointer
    pos += 1 + c;
  }
  return len;
}

bool parseDnsAResponse(const uint8_t* resp, int rLen, IPAddress& outIp, int& outRcode, int& outAn) {
  if (rLen < 12) return false;
  outRcode = resp[3] & 0x0F;
  uint16_t qdCount = (resp[4] << 8) | resp[5];
  outAn = (resp[6] << 8) | resp[7];
  if (outRcode != 0 || outAn == 0) return false;

  int pos = 12;
  for (uint16_t q = 0; q < qdCount && pos < rLen; q++) {
    pos = skipDnsName(resp, rLen, pos);
    pos += 4;
  }
  for (int a = 0; a < outAn && pos + 10 <= rLen; a++) {
    pos = skipDnsName(resp, rLen, pos);
    if (pos + 10 > rLen) break;
    uint16_t rtype = (resp[pos] << 8) | resp[pos + 1];
    uint16_t rdlen = (resp[pos + 8] << 8) | resp[pos + 9];
    pos += 10;
    if (pos + rdlen > rLen) break;
    if (rtype == 1 && rdlen == 4) {
      outIp = IPAddress(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
      return true;
    }
    pos += rdlen;
  }
  return false;
}

void queryDnsBatch(const char* dnsIpStr, const char** hosts, int count, int timeoutMs,
                   int* outMs, IPAddress* outIps, int* outRcodes, int* outAns) {
  for (int i = 0; i < count; i++) {
    outMs[i] = -1;
    outIps[i] = IPAddress(0, 0, 0, 0);
    if (outRcodes) outRcodes[i] = -1;
    if (outAns) outAns[i] = 0;
  }

  IPAddress dnsIp;
  if (!dnsIp.fromString(dnsIpStr)) return;

  int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock < 0) return;

  int flags = fcntl(sock, F_GETFL, 0);
  fcntl(sock, F_SETFL, flags | O_NONBLOCK);

  struct sockaddr_in dest;
  memset(&dest, 0, sizeof(dest));
  dest.sin_family = AF_INET;
  dest.sin_port = htons(53);
  dest.sin_addr.s_addr = (uint32_t)dnsIp;

  uint16_t baseTx = txIdCounter;
  txIdCounter += count;

  bool done[4] = {false, false, false, false};
  int remaining = count;
  unsigned long t0 = millis();

  for (int i = 0; i < count; i++) {
    uint8_t pkt[128];
    int qLen = buildDnsQuery(pkt, hosts[i], (uint16_t)(baseTx + i));
    sendto(sock, pkt, qLen, 0, (struct sockaddr*)&dest, sizeof(dest));
  }

  uint8_t resp[512];
  while (remaining > 0 && (long)(millis() - t0) < timeoutMs) {
    struct sockaddr_in src;
    socklen_t srclen = sizeof(src);
    int rLen = recvfrom(sock, resp, sizeof(resp), 0, (struct sockaddr*)&src, &srclen);
    if (rLen >= 12) {
      uint16_t rxId = (resp[0] << 8) | resp[1];
      int idx = (int)(uint16_t)(rxId - baseTx);
      if (idx >= 0 && idx < count && !done[idx]) {
        done[idx] = true;
        remaining--;
        int rtt = (int)(millis() - t0);
        int rc = -1, an = 0;
        IPAddress ip;
        if (parseDnsAResponse(resp, rLen, ip, rc, an)) {
          outMs[idx] = rtt;
          outIps[idx] = ip;
        } else {
          outMs[idx] = -3;
        }
        if (outRcodes) outRcodes[idx] = rc;
        if (outAns) outAns[idx] = an;
      }
      continue;
    }
    server.handleClient();
    delay(2);
  }

  close(sock);
}

int testTcpPort(IPAddress ip, uint16_t port, int timeoutMs) {
  WiFiClient client;
  unsigned long t0 = millis();
  bool ok = client.connect(ip, port, timeoutMs);
  int rtt = (int)(millis() - t0);
  if (ok) {
    client.stop();
    return rtt;
  }
  return -1;
}

void testSingleDns(int idx) {
  const DnsEntry& entry = DNS_LIST[idx];
  if (irOnlyFilter && strcmp(entry.region, "IR") != 0) {
    results[idx].status = ST_PENDING;
    return;
  }

  digitalWrite(LED_PIN, !digitalRead(LED_PIN));

  int startGame = (currentMode == GAME_ALL) ? 0 : (int)currentMode;
  int endGame   = (currentMode == GAME_ALL) ? 3 : (int)currentMode;
  int count = endGame - startGame + 1;

  const char* hosts[4];
  int gameIds[4];
  for (int i = 0; i < count; i++) {
    gameIds[i] = startGame + i;
    hosts[i] = GAMES[gameIds[i]].host;
  }

  int dMs[4];
  IPAddress resolved[4];
  queryDnsBatch(entry.ip, hosts, count, dnsTimeoutMs, dMs, resolved, nullptr, nullptr);

  int32_t sumDns = 0;
  int32_t sumTcp = 0;
  int okCount = 0;
  int dnsOkCount = 0;
  bool anySinkhole = false;
  IPAddress lastIp(0, 0, 0, 0);
  uint8_t mask = 0;

  for (int i = 0; i < count; i++) {
    if (dMs[i] < 0) continue;

    dnsOkCount++;
    sumDns += dMs[i];
    lastIp = resolved[i];

    if (isSinkholeIp(resolved[i])) {
      anySinkhole = true;
      continue;
    }

    int g = gameIds[i];
    int tMs = testTcpPort(resolved[i], GAMES[g].tcpPort, tcpTimeoutMs);
    if (tMs >= 0) {
      okCount++;
      sumTcp += tMs;
      mask |= (1 << g);
    }
  }

  results[idx].resolvedIp = (uint32_t)lastIp;
  results[idx].passedGames = mask;

  if (okCount > 0) {
    results[idx].dnsMs = (int16_t)(sumDns / dnsOkCount);
    results[idx].tcpMs = (int16_t)(sumTcp / okCount);
    results[idx].status = ST_OK;
  } else if (anySinkhole) {
    results[idx].dnsMs = (int16_t)(sumDns / dnsOkCount);
    results[idx].tcpMs = -1;
    results[idx].status = ST_SINKHOLE;
  } else if (dnsOkCount > 0) {
    results[idx].dnsMs = (int16_t)(sumDns / dnsOkCount);
    results[idx].tcpMs = -1;
    results[idx].status = ST_TCP_FAIL;
  } else {
    results[idx].dnsMs = -1;
    results[idx].tcpMs = -1;
    results[idx].status = ST_DNS_FAIL;
  }
}

void printTopSerial(int limit = 15) {
  int indices[DNS_COUNT];
  int count = 0;
  for (int i = 0; i < DNS_COUNT; i++) {
    if (results[i].status == ST_OK) indices[count++] = i;
  }
  for (int i = 0; i < count - 1; i++) {
    for (int j = i + 1; j < count; j++) {
      int a = results[indices[i]].dnsMs + results[indices[i]].tcpMs;
      int b = results[indices[j]].dnsMs + results[indices[j]].tcpMs;
      if (b < a) { int t = indices[i]; indices[i] = indices[j]; indices[j] = t; }
    }
  }
  Serial.printf("\n=== TOP %d WORKING DNS (of %d OK) ===\n", min(limit, count), count);
  for (int i = 0; i < min(limit, count); i++) {
    int idx = indices[i];
    IPAddress ip(results[idx].resolvedIp);
    Serial.printf("%2d. %-15s | %-20s | %s | DNS:%3dms TCP:%3dms -> %s (games:%d)\n",
      i + 1, DNS_LIST[idx].ip, DNS_LIST[idx].provider, DNS_LIST[idx].region,
      results[idx].dnsMs, results[idx].tcpMs, ip.toString().c_str(), results[idx].passedGames);
  }
}

const char INDEX_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32 Game DNS Tester</title>
<style>
  :root{--bg:#0f172a;--card:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--acc:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--bd:#334155;}
  *{box-sizing:border-box;font-family:system-ui,-apple-system,sans-serif;}
  body{margin:0;padding:16px;background:var(--bg);color:var(--text);}
  .wrap{max-width:1050px;margin:0 auto;}
  h1{font-size:1.3rem;margin:0 0 12px;display:flex;align-items:center;gap:10px;}
  .bar{display:flex;flex-wrap:wrap;gap:8px;background:var(--card);padding:12px;border-radius:10px;border:1px solid var(--bd);margin-bottom:12px;align-items:center;}
  select,button,label{font-size:0.9rem;}
  select,button{background:#0f172a;color:var(--text);border:1px solid var(--bd);padding:7px 12px;border-radius:7px;cursor:pointer;}
  button.primary{background:var(--acc);color:#0f172a;font-weight:600;border:none;}
  button.danger{background:var(--bad);color:#fff;border:none;}
  .prog{background:var(--card);padding:10px 12px;border-radius:10px;border:1px solid var(--bd);margin-bottom:12px;}
  .track{height:8px;background:#0f172a;border-radius:99px;overflow:hidden;margin-top:6px;}
  .fill{height:100%;background:var(--acc);width:0%;transition:width .25s;}
  table{width:100%;border-collapse:collapse;background:var(--card);border-radius:10px;overflow:hidden;font-size:0.86rem;}
  th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--bd);}
  th{background:#0f172a;color:var(--muted);font-weight:600;position:sticky;top:0;}
  .pill{padding:2px 7px;border-radius:99px;font-size:0.75rem;font-weight:600;}
  .ok{background:#14532d;color:#86efac;}
  .sink{background:#78350f;color:#fde68a;}
  .fail{background:#7f1d1d;color:#fca5a5;}
  .muted{color:var(--muted);}
</style>
</head>
<body>
<div class="wrap">
  <h1>ESP32 Game DNS Tester <span class="muted" style="font-size:0.85rem">(500 WhiteGame DNS)</span></h1>
  <div class="bar">
    <select id="game">
      <option value="4">All Games (LoL + MLBB + PUBG)</option>
      <option value="0">League of Legends (Auth: authenticate.riotgames.com)</option>
      <option value="1">League of Legends (Main: riotgames.com)</option>
      <option value="2">Mobile Legends (api.mobilelegends.com)</option>
      <option value="3">PUBG Mobile (pubgmobile.com)</option>
    </select>
    <label><input type="checkbox" id="irOnly"> IR DNS only (176)</label>
    <label><input type="checkbox" id="okOnly" checked> Working only</label>
    <button class="primary" onclick="startScan()">Start Scan</button>
    <button class="danger" onclick="stopScan()">Stop</button>
    <button onclick="location.href='/api/csv'">Export CSV</button>
  </div>
  <div class="prog">
    <div id="statusText">Idle</div>
    <div class="track"><div class="fill" id="fill"></div></div>
  </div>
  <table>
    <thead><tr><th>#</th><th>DNS IP</th><th>Provider</th><th>Region</th><th>Status</th><th>DNS ms</th><th>TCP 443 ms</th><th>Resolved IP</th><th>Games</th></tr></thead>
    <tbody id="tbody"></tbody>
  </table>
</div>
<script>
const GM = {0:'LoL-Auth',1:'LoL',2:'MLBB',3:'PUBG',4:'All'};
async function startScan(){
  const g = document.getElementById('game').value;
  const ir = document.getElementById('irOnly').checked ? 1 : 0;
  await fetch(`/api/start?game=${g}&ir=${ir}`);
  refresh();
}
async function stopScan(){ await fetch('/api/stop'); refresh(); }
function gamesMask(m){
  let a=[]; if(m&1)a.push('LoL-Auth'); if(m&2)a.push('LoL'); if(m&4)a.push('MLBB'); if(m&8)a.push('PUBG');
  return a.join(', ')||'-';
}
async function refresh(){
  const okOnly = document.getElementById('okOnly').checked ? 1 : 0;
  const r = await fetch(`/api/status?ok=${okOnly}`);
  const d = await r.json();
  const pct = Math.round((d.index / d.total) * 100);
  document.getElementById('fill').style.width = pct + '%';
  document.getElementById('statusText').textContent =
    `${d.scanning ? 'Scanning' : 'Done/Idle'} — ${d.index}/${d.total} (${pct}%) | Mode: ${GM[d.game]} | Working: ${d.okCount}`;
  const tb = document.getElementById('tbody');
  tb.innerHTML = d.rows.map((x,i)=>{
    let cls='fail', lbl='FAIL';
    if(x.st===1){cls='ok';lbl='OK';}
    else if(x.st===2){cls='sink';lbl='SINKHOLE';}
    else if(x.st===4){cls='fail';lbl='TCP FAIL';}
    else if(x.st===3){cls='fail';lbl='DNS FAIL';}
    return `<tr><td>${i+1}</td><td><b>${x.ip}</b></td><td>${x.prov}</td><td>${x.reg}</td>`+
      `<td><span class="pill ${cls}">${lbl}</span></td>`+
      `<td>${x.dns>=0?x.dns:'-'}</td><td>${x.tcp>=0?x.tcp:'-'}</td>`+
      `<td class="muted">${x.res}</td><td>${gamesMask(x.mask)}</td></tr>`;
  }).join('');
}
setInterval(refresh, 1500);
refresh();
</script>
</body>
</html>)rawliteral";

void handleRoot() {
  server.send_P(200, "text/html", INDEX_HTML);
}

void handleStart() {
  if (server.hasArg("game")) {
    int g = server.arg("game").toInt();
    if (g >= 0 && g <= 4) currentMode = (GameMode)g;
  }
  irOnlyFilter = server.hasArg("ir") && server.arg("ir") == "1";
  resetResults();
  scanning = true;
  Serial.printf("Scan started: mode=%d irOnly=%d\n", (int)currentMode, irOnlyFilter);
  server.send(200, "application/json", "{\"ok\":true}");
}

void handleStop() {
  scanning = false;
  Serial.println("Scan stopped by user.");
  server.send(200, "application/json", "{\"ok\":true}");
}

void handleProbe() {
  String dns = server.hasArg("dns") ? server.arg("dns") : "1.1.1.1";
  String host = server.hasArg("host") ? server.arg("host") : "pubgmobile.com";
  const char* hArr[1] = { host.c_str() };
  int dMs[1], rc[1], an[1];
  IPAddress resolved[1];
  queryDnsBatch(dns.c_str(), hArr, 1, 2000, dMs, resolved, rc, an);
  int tMs = (dMs[0] >= 0 && !isSinkholeIp(resolved[0])) ? testTcpPort(resolved[0], 443, 2000) : -1;
  String json = "{\"dns\":\"" + dns + "\",\"host\":\"" + host + "\",\"dnsMs\":" + String(dMs[0]) +
                ",\"rcode\":" + String(rc[0]) + ",\"an\":" + String(an[0]) +
                ",\"ip\":\"" + resolved[0].toString() + "\",\"tcpMs\":" + String(tMs) + "}";
  server.send(200, "application/json", json);
}

void handleStatus() {
  bool okOnly = !server.hasArg("ok") || server.arg("ok") == "1";
  int okCount = 0;
  int indices[DNS_COUNT];
  int n = 0;

  for (int i = 0; i < DNS_COUNT; i++) {
    if (results[i].status == ST_OK) okCount++;
    if (results[i].status == ST_PENDING) continue;
    if (okOnly && results[i].status != ST_OK) continue;
    indices[n++] = i;
  }

  // Sort: OK first, then by (dnsMs + tcpMs) ascending
  for (int i = 0; i < n - 1; i++) {
    for (int j = i + 1; j < n; j++) {
      auto score = [](const TestResult& r) -> int {
        if (r.status == ST_OK) return r.dnsMs + r.tcpMs - (__builtin_popcount(r.passedGames) * 200);
        if (r.status == ST_SINKHOLE) return 50000 + r.dnsMs;
        if (r.status == ST_TCP_FAIL) return 60000 + r.dnsMs;
        return 90000;
      };
      if (score(results[indices[j]]) < score(results[indices[i]])) {
        int t = indices[i]; indices[i] = indices[j]; indices[j] = t;
      }
    }
  }

  int limit = min(n, 80); // Keep JSON payload fast & light
  String json = "{";
  json += "\"scanning\":" + String(scanning ? "true" : "false") + ",";
  json += "\"index\":" + String(scanIndex) + ",";
  json += "\"total\":" + String(DNS_COUNT) + ",";
  json += "\"game\":" + String((int)currentMode) + ",";
  json += "\"okCount\":" + String(okCount) + ",";
  json += "\"rows\":[";

  for (int k = 0; k < limit; k++) {
    int idx = indices[k];
    IPAddress resIp(results[idx].resolvedIp);
    if (k > 0) json += ",";
    json += "{\"ip\":\"" + String(DNS_LIST[idx].ip) + "\",";
    json += "\"prov\":\"" + String(DNS_LIST[idx].provider) + "\",";
    json += "\"reg\":\"" + String(DNS_LIST[idx].region) + "\",";
    json += "\"st\":" + String(results[idx].status) + ",";
    json += "\"dns\":" + String(results[idx].dnsMs) + ",";
    json += "\"tcp\":" + String(results[idx].tcpMs) + ",";
    json += "\"res\":\"" + resIp.toString() + "\",";
    json += "\"mask\":" + String(results[idx].passedGames) + "}";
  }
  json += "]}";
  server.send(200, "application/json", json);
}

void handleCsv() {
  String csv = "ip,provider,region,status,dns_ms,tcp_ms,resolved_ip,games_mask\n";
  for (int i = 0; i < DNS_COUNT; i++) {
    if (results[i].status == ST_PENDING) continue;
    IPAddress resIp(results[i].resolvedIp);
    csv += String(DNS_LIST[i].ip) + ",\"" + String(DNS_LIST[i].provider) + "\"," +
           String(DNS_LIST[i].region) + "," + String(results[i].status) + "," +
           String(results[i].dnsMs) + "," + String(results[i].tcpMs) + "," +
           resIp.toString() + "," + String(results[i].passedGames) + "\n";
  }
  server.sendHeader("Content-Disposition", "attachment; filename=esp32_game_dns_results.csv");
  server.send(200, "text/csv", csv);
}

void handleSerialCommand() {
  if (!Serial.available()) return;
  String cmd = Serial.readStringUntil('\n');
  cmd.trim();
  cmd.toLowerCase();
  if (cmd == "start all")          { currentMode = GAME_ALL; resetResults(); scanning = true; }
  else if (cmd == "start lol")     { currentMode = GAME_LOL_MAIN; resetResults(); scanning = true; }
  else if (cmd == "start lolauth") { currentMode = GAME_LOL_AUTH; resetResults(); scanning = true; }
  else if (cmd == "start mlbb")    { currentMode = GAME_MLBB; resetResults(); scanning = true; }
  else if (cmd == "start pubg")    { currentMode = GAME_PUBG; resetResults(); scanning = true; }
  else if (cmd == "stop")      { scanning = false; Serial.println("Stopped."); }
  else if (cmd == "top")       { printTopSerial(20); }
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  resetResults();

  Serial.print("Connecting to ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  while (WiFi.status() != WL_CONNECTED) {
    delay(400);
    digitalWrite(LED_PIN, !digitalRead(LED_PIN));
    Serial.print(".");
  }
  digitalWrite(LED_PIN, HIGH);
  Serial.println("\nWiFi connected!");
  Serial.print("Dashboard URL: http://");
  Serial.println(WiFi.localIP());
  Serial.println("Serial cmds: start all | start lol | start lolauth | start mlbb | start pubg | stop | top");

  server.on("/", handleRoot);
  server.on("/api/start", handleStart);
  server.on("/api/stop", handleStop);
  server.on("/api/status", handleStatus);
  server.on("/api/csv", handleCsv);
  server.on("/api/probe", handleProbe);
  server.begin();
}

void loop() {
  server.handleClient();
  handleSerialCommand();

  if (scanning) {
    if (scanIndex < DNS_COUNT) {
      testSingleDns(scanIndex);
      if (scanIndex % 25 == 0) {
        Serial.printf("Progress: %d/%d\n", scanIndex + 1, DNS_COUNT);
      }
      scanIndex++;
    } else {
      scanning = false;
      digitalWrite(LED_PIN, HIGH);
      Serial.println("Scan complete!");
      printTopSerial(20);
    }
  }
}
