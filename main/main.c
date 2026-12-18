#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include <stdatomic.h>
#include "esp_timer.h"
static atomic_uint blocked_queries, http_checks, nintendo_queries;
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_wifi_ap_get_sta_list.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "esp_system.h"
#define FW_VERSION "v1.3.1"
typedef struct { char domain[256]; char ip[16]; unsigned sec; bool probe; } dns_entry;
static dns_entry logs[50];
static unsigned log_next, log_count;
static portMUX_TYPE log_lock=portMUX_INITIALIZER_UNLOCKED;
typedef struct { uint8_t mac[6]; int64_t since; bool active; } client_age;
static client_age ages[4];
static portMUX_TYPE age_lock=portMUX_INITIALIZER_UNLOCKED;
static int client_seconds(const uint8_t *mac){
    int result=-1; int64_t now=esp_timer_get_time();
    portENTER_CRITICAL(&age_lock);
    for(int i=0;i<4;i++)if(ages[i].active&&!memcmp(ages[i].mac,mac,6))result=(int)((now-ages[i].since)/1000000);
    portEXIT_CRITICAL(&age_lock);return result;
}
static const char *TAG="offline-ap";
static char ssid[33]="Switch-Offline", password[64]="SwitchLocal2026";
static bool suffix_match(const char *name, const char *suffix) {
    size_t n = strlen(name), m = strlen(suffix);
    return n >= m && !strcmp(name + n - m, suffix) &&
           (n == m || name[n - m - 1] == '.');
}
static bool is_probe(const char *name) {
    return suffix_match(name, "ctest.cdn.nintendo.net") ||
           suffix_match(name, "ctest.srv.nintendo.net") ||
           suffix_match(name, "conntest.nintendowifi.net");
}
static bool is_nintendo(const char *name) {
    static const char *domains[] = {
        "nintendo.net", "nintendo.com", "nintendowifi.net",
        "nintendoswitch.cn", "nintendo.co.jp", "nintendo.co.uk",
        "nintendo-europe.com", "nintendo.com.au", "nintendo.co.kr",
        "nintendo.com.hk", "nintendo.com.tw", "nintendo.cn", NULL
    };
    for (int i = 0; domains[i]; ++i)
        if (suffix_match(name, domains[i])) return true;
    return false;
}
static void dns_task(void *arg) {
    (void)arg;
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in local = {
        .sin_family=AF_INET, .sin_port=htons(53),
        .sin_addr.s_addr=htonl(INADDR_ANY)
    };
    if (s < 0 || bind(s, (struct sockaddr *)&local, sizeof(local)) < 0) {
        ESP_LOGE(TAG, "DNS bind failed");
        if (s >= 0) close(s);
        vTaskDelete(NULL); return;
    }
    uint8_t b[512];
    while (1) {
        struct sockaddr_in peer; socklen_t len=sizeof(peer);
        int n=recvfrom(s,b,sizeof(b),0,(struct sockaddr *)&peer,&len);
        if (n < 17 || (b[2]&0x80) || b[4]!=0 || b[5]!=1) continue;
        char name[256]; int name_len=0, p=12;
        bool valid=true;
        while (p<n && b[p]) {
            int lab=b[p++];
            if (lab>63 || p+lab>n || name_len+lab+1>=sizeof(name)) { valid=false; break; }
            if (name_len) name[name_len++]='.';
            for (int i=0; i<lab; ++i)
                name[name_len++]=(char)tolower((unsigned char)b[p++]);
        }
        if (!valid || p>=n || b[p]!=0 || p+5>n) continue;
        name[name_len]=0; p++;
        uint16_t type=((uint16_t)b[p]<<8)|b[p+1];
        uint16_t cls=((uint16_t)b[p+2]<<8)|b[p+3];
        p+=4;
        bool probe=cls==1 && is_probe(name);
        bool nintendo=cls==1 && is_nintendo(name);
        /* Non-Nintendo traffic is not forwarded: this AP has no uplink. */
        b[2]=0x81; b[3]=(probe||nintendo)?0x80:0x83;
        memset(b+6,0,6); /* answer/authority/additional counts */
        int answer_size=0; uint8_t rdata[16]={0};
        if (probe && type==1) {
            rdata[0]=192; rdata[1]=168; rdata[2]=4; rdata[3]=1; answer_size=4;
        } else if (!probe && nintendo && type==1) {
            answer_size=4; /* sinkhole A: 0.0.0.0 */
        } else if (!probe && nintendo && type==28) {
            answer_size=16; /* sinkhole AAAA: :: */
        }
        if (answer_size && p+12+answer_size<=(int)sizeof(b)) {
            int q=p;
            b[q++]=0xc0; b[q++]=0x0c; /* name pointer */
            b[q++]=(uint8_t)(type>>8); b[q++]=(uint8_t)type;
            b[q++]=0; b[q++]=1;     /* class IN */
            b[q++]=0; b[q++]=0; b[q++]=0; b[q++]=60;
            b[q++]=0; b[q++]=(uint8_t)answer_size;
            memcpy(b+q,rdata,answer_size); q+=answer_size;
            p=q; b[7]=1;
        }
        if (!probe) { atomic_fetch_add(&blocked_queries,1); if(nintendo) atomic_fetch_add(&nintendo_queries,1); }
        dns_entry entry={0}; 
        for(int j=0;j<name_len;j++) entry.domain[j]=(isalnum((unsigned char)name[j])||name[j]=='.'||name[j]=='-'||name[j]=='_')?name[j]:'?';
        inet_ntop(AF_INET,&peer.sin_addr,entry.ip,sizeof(entry.ip));
        entry.sec=(unsigned)(esp_timer_get_time()/1000000); entry.probe=probe;
        portENTER_CRITICAL(&log_lock);
        logs[log_next]=entry; log_next=(log_next+1)%50; if(log_count<50)log_count++;
        portEXIT_CRITICAL(&log_lock);
        sendto(s,b,p,0,(struct sockaddr *)&peer,len);
    }
}
static const char dashboard[] = "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta charset=\"utf-8\"><title>Switch Offline</title><style> *{box-sizing:border-box}body{background:#101318;color:#e5e7eb;font:15px system-ui,sans-serif;margin:0}main{max-width:640px;margin:auto;padding:20px}h1{font-size:25px;margin:0}h2{font-size:16px;margin:24px 0 12px}small{color:#a4adba}section,.tile{background:#191e26;border:1px solid #29313d;border-radius:14px;padding:16px;margin:12px 0}.green{color:#4ade80}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}.grid.two{grid-template-columns:repeat(2,1fr)}.tile{margin:0;padding:12px}.value{font-size:22px;font-weight:700;display:block}.device{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:14px 0;border-bottom:1px solid #29313d}.device:last-child{border:0}.device small{display:block;overflow-wrap:anywhere}.right{text-align:right;white-space:nowrap}.bar{display:inline-block;width:4px;margin-left:3px;border-radius:2px;background:#4ade80}.dim{background:#394353}.line{display:flex;justify-content:space-between;padding:7px 0}footer{text-align:center;margin:22px 0;color:#a4adba;font-size:12px}html.light body{background:#f2f4f7;color:#172033}html.light section,html.light .tile{background:white;border-color:#dce2ea}html.light small,html.light footer{color:#586579}html.light .green{color:#15803d}button{background:transparent;color:inherit;border:1px solid #77818d;border-radius:6px;padding:5px;cursor:pointer}.log{overflow-wrap:anywhere;padding:8px 0;border-bottom:1px solid #394353}.head{display:flex;align-items:center;gap:12px}.head button{margin-left:auto}.ico{width:24px;height:24px;vertical-align:middle;color:#60a5fa;flex:none}.device{justify-content:flex-start}.right{margin-left:auto}.device button{border:0;margin-left:8px}.log{display:flex;gap:10px;align-items:center;border-color:#29313d}.log span{min-width:0;overflow-wrap:anywhere}.grid.two{margin-bottom:8px}.tile .ico{display:block;margin-bottom:8px}section{margin:10px 0}select{background:transparent;color:inherit;padding:8px;border-radius:8px}button{padding:8px}body{background:#13151a;color:#f4f5f7;font-size:16px}main{max-width:640px;padding:20px 18px}h1{font-size:26px;letter-spacing:-.6px}h2{font-size:19px;margin:22px 0 14px}small{font-size:14px;color:#a8abb3}section,.tile{background:#191f26;border:0;border-radius:18px;padding:16px}.head{margin-bottom:18px}.head>span,.device>span{display:grid;place-items:center;background:#252e3a;border-radius:14px;width:48px;height:48px;flex:none}.head button{border:0;font-size:24px;color:#a8abb3}.protecthead{display:flex;align-items:center;gap:12px;padding-bottom:18px;margin-bottom:8px;border-bottom:1px solid #343a43}.protecthead>div{flex:1;min-width:0}.protecthead strong{font-size:19px}.protecthead small{display:block;margin-top:6px}.protecthead .ico{color:#35c66b;width:32px;height:32px}.active,.connected{color:#35c66b!important}.line{align-items:center;gap:8px;padding:8px 0}.line strong{font-size:18px}.grid{gap:10px}.tile{padding:16px 14px}.value{font-size:26px;margin-bottom:5px}.sectionhead{display:flex;justify-content:space-between;align-items:center}.sectionhead small{font-weight:400}.device{padding:22px 0;gap:12px;border-color:#343a43}.device:first-child{padding-top:6px}.device:last-child{padding-bottom:6px}.device>div:nth-child(2){flex:1;min-width:0}.device strong{font-size:18px;line-height:1.4}.device small{margin-top:5px}.device button{padding:0 3px;vertical-align:middle}.device button .ico{width:17px;height:17px;color:#a8abb3}.device[data-mac=\"80:d2:e5:75:03:37\"]>span .ico{color:#fb7185}.device[data-mac=\"c0:a4:cf:56:f7:98\"]>span .ico{color:#60a5fa}.bar{background:#35c66b}.bar.dim{background:#394353}.right{flex:none}.right small{font-size:13px}html.light .head>span,html.light .device>span{background:#e5eaf1}html.light .protecthead,html.light .device{border-color:#dce2ea}@media(max-width:380px){main{padding:14px 10px}.device{gap:8px}.device>span{width:36px;height:36px}.device strong{font-size:16px}.tile{padding:12px 8px}.value{font-size:22px}}.dns .tile{padding:18px;min-height:130px}.dns .value{font-size:34px;margin:8px 0}.dns .tile:nth-child(1) .ico{color:#fb7185}.dns .tile:nth-child(2) .ico{color:#fb923c}.dns .tile:nth-child(3) .ico{color:#94a3b8}.dns .tile:nth-child(4) .ico{color:#35c66b}.filters{display:flex;gap:8px;margin:12px 0 18px}.filters button{border:0;border-radius:24px;color:#a8abb3;padding:9px 18px;font-size:16px}.filters button[aria-pressed=true]{background:#303238;color:#fff}.log{display:flex;flex-direction:column;align-items:stretch;gap:8px;padding:20px 0;border-bottom:1px solid #343a43}.log:last-child{border:0}.logtop{display:flex;justify-content:space-between;gap:8px}.log strong{font-size:17px;overflow-wrap:anywhere}.log .blocked{color:#f87171}.log .local{color:#35c66b}html.light .filters button[aria-pressed=true]{background:#dce2ea;color:#172033}</style></head><body><main><div class=\"head\"><span data-icon=\"wifi\"></span><div><h1>Switch Offline</h1><small>ESP32 Access Point · v1.3.1</small></div><button id=\"theme\" aria-label=\"Toggle theme\">☀</button></div><section class=\"protection\"><div class=\"protecthead\"><span data-icon=\"shield\"></span><div><strong>Offline protection</strong><small>No upstream Wi-Fi or NAT</small></div><span class=\"green active\">Active</span></div><div class=\"line\"><small>Internet uplink</small><strong>Disabled</strong></div><div class=\"line\"><small>Local gateway</small><strong>192.168.4.1</strong></div></section><div class=\"grid\"><div class=\"tile\"><span class=\"value\" id=\"count\">—</span><small>Clients</small></div><div class=\"tile\"><span class=\"value\">2.4 GHz</span><small>Wi-Fi band</small></div><div class=\"tile\"><span class=\"value\">6</span><small>Channel</small></div></div><h2 class=\"sectionhead\">Connected devices <small id=\"activeCount\"></small></h2><section id=\"devices\">Loading…</section><h2>DNS activity</h2><div class=\"grid two dns\"><div class=\"tile\"><span data-icon=\"shield\"></span><span class=\"value\" id=\"blocked\">—</span><small>Blocked queries</small></div><div class=\"tile\"><span data-icon=\"globe\"></span><span class=\"value\" id=\"nin\">—</span><small>Nintendo blocked</small></div><div class=\"tile\"><span data-icon=\"block\"></span><span class=\"value\" id=\"other\">—</span><small>Other blocked</small></div><div class=\"tile\"><span data-icon=\"check\"></span><span class=\"value\" id=\"checks\">—</span><small>Connectivity checks</small></div></div><h2>Recent DNS activity</h2><div class=\"filters\" role=\"group\" aria-label=\"DNS activity filter\"><button data-filter=\"all\" aria-pressed=\"true\">All</button><button data-filter=\"blocked\" aria-pressed=\"false\">Blocked</button><button data-filter=\"check\" aria-pressed=\"false\">Checks</button></div><section id=\"logs\"></section><h2>System information</h2><section><div class=\"line\"><small>Firmware</small><span>v1.3.1</span></div><div class=\"line\"><small>Uptime</small><span id=\"uptime\">—</span></div><div class=\"line\"><small>Free heap</small><span id=\"heap\">—</span></div><div class=\"line\"><small>Network mode</small><span>AP only</span></div></section><footer id=\"state\">Refreshing every 5 seconds</footer></main><script>const paths={globe:'<circle cx=\"11\" cy=\"12\" r=\"9\"/><path d=\"M2 12h18M11 3c-5 5-5 13 0 18M11 3c3 3 4 6 4 9\"/><rect x=\"16\" y=\"8\" width=\"7\" height=\"6\" rx=\"1\"/><path d=\"M18 8V6a2 2 0 0 1 4 0v2\"/>',wifi:'<path d=\"M2 8a16 16 0 0 1 20 0M5 12a11 11 0 0 1 14 0M9 16a5 5 0 0 1 6 0\"/><circle cx=\"12\" cy=\"20\" r=\"1\"/>',shield:'<path d=\"M12 2 3 6v6c0 5 9 10 9 10s9-5 9-10V6zM8 12l3 3 5-6\"/>',game:'<rect x=\"2\" y=\"6\" width=\"20\" height=\"12\" rx=\"5\"/><path d=\"M7 9v6M4 12h6M16 10h1M19 14h1\"/>',phone:'<rect x=\"6\" y=\"2\" width=\"12\" height=\"20\" rx=\"3\"/><path d=\"M10 18h4\"/>',monitor:'<rect x=\"2\" y=\"3\" width=\"20\" height=\"14\" rx=\"2\"/><path d=\"M12 17v4M8 21h8\"/>',edit:'<path d=\"m4 16-1 5 5-1L21 7l-4-4z\"/>',clock:'<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 6v6l4 2\"/>',block:'<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m6 6 12 12\"/>',check:'<circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m7 12 3 3 7-7\"/>'};function ico(k){const s=document.createElement('span');s.innerHTML='<svg class=\"ico\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\" stroke-linecap=\"round\" stroke-linejoin=\"round\">'+paths[k]+'</svg>';return s}document.querySelectorAll('[data-icon]').forEach(s=>s.append(ico(s.dataset.icon)));document.getElementById('theme').onclick=()=>{document.documentElement.classList.toggle('light');try{localStorage.setItem('theme',document.documentElement.classList.contains('light')?'light':'dark')}catch(e){}};try{if(localStorage.getItem('theme')==='light')document.documentElement.classList.add('light')}catch(e){};function duration(s){return s<0?'Unknown':Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m '+s%60+'s'}const el=id=>document.getElementById(id);let filter='all',lastLogs=[],lastClients=[];function renderLogs(){el('logs').replaceChildren();for(const l of lastLogs){if(filter!=='all'&&filter!==l.kind)continue;const div=document.createElement('div');div.className='log';const top=document.createElement('div');top.className='logtop';const time=document.createElement('small');time.textContent='Uptime '+duration(l.sec);const status=document.createElement('span');status.className=l.kind==='check'?'local':'blocked';status.textContent=l.kind==='check'?'Local response':'Blocked';top.append(time,status);const domain=document.createElement('strong');domain.textContent=l.domain;const who=document.createElement('small');const client=lastClients.find(c=>c.ip===l.ip);who.textContent=client?(client.name||names[client.mac]||l.ip):l.ip;div.append(top,domain,who);el('logs').append(div)}if(!el('logs').children.length)el('logs').textContent='No matching activity';}document.querySelectorAll('[data-filter]').forEach(b=>b.onclick=()=>{filter=b.dataset.filter;document.querySelectorAll('[data-filter]').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));renderLogs()});const names={'80:d2:e5:75:03:37':'Nintendo Switch OLED','c0:a4:cf:56:f7:98':'Nintendo Switch 2','5e:45:5d:78:31:8d':'iPhone (known MAC)'};async function refresh(){try{const r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)throw Error();const d=await r.json();el('count').textContent=d.clients.length;el('activeCount').textContent=d.clients.length+' active';el('blocked').textContent=d.blocked;el('checks').textContent=d.checks;el('nin').textContent=d.nintendo;el('other').textContent=d.blocked-d.nintendo;el('uptime').textContent=Math.floor(d.uptime/3600)+'h '+Math.floor(d.uptime%3600/60)+'m '+d.uptime%60+'s';el('heap').textContent=Math.round(d.heap/1024)+' KB';el('devices').replaceChildren();for(const c of d.clients){const row=document.createElement('div');row.className='device';const left=document.createElement('div');const name=document.createElement('strong');name.textContent=c.name||names[c.mac]||'Unknown device';const edit=document.createElement('button');edit.append(ico('edit'));edit.setAttribute('aria-label','Rename device');edit.onclick=async()=>{const v=prompt('Device name',name.textContent);if(v===null)return;const res=await fetch('/api/name',{method:'POST',body:c.mac+'\\n'+v});if(!res.ok)alert('Unable to save name');};const mac=document.createElement('small');mac.textContent=c.mac.toUpperCase();const age=document.createElement('small');age.className='connected';age.textContent='Connected · '+duration(c.age);const ip=document.createElement('small');ip.textContent=c.ip||'IP pending';left.append(name,edit,mac,ip,age);const right=document.createElement('div');right.className='right';const bars=document.createElement('div');const level=c.rssi>=-60?4:c.rssi>=-70?3:c.rssi>=-80?2:1;for(let i=0;i<4;i++){const b=document.createElement('i');b.className='bar'+(i>=level?' dim':'');b.style.height=(5+i*4)+'px';bars.append(b)}const signal=document.createElement('small');signal.textContent=c.rssi+' dBm';right.append(bars,signal);row.dataset.mac=c.mac;row.append(ico(c.mac==='80:d2:e5:75:03:37'||c.mac==='c0:a4:cf:56:f7:98'?'game':c.mac==='5e:45:5d:78:31:8d'?'phone':'monitor'),left,right);el('devices').append(row)}if(!d.clients.length)el('devices').textContent='No connected devices';const logs=await fetch('/api/log',{cache:'no-store'}).then(r=>r.json());lastLogs=logs;lastClients=d.clients;renderLogs();el('state').textContent='Live · Refreshing every 5 seconds'}catch(e){el('state').textContent='Status unavailable · Retrying'}finally{setTimeout(refresh,5000)}}refresh();</script></body></html>";
static esp_err_t status(httpd_req_t *r) {
    httpd_resp_set_type(r,"text/html; charset=utf-8");
    httpd_resp_set_hdr(r,"Cache-Control","no-store");
    return httpd_resp_send(r,dashboard,sizeof(dashboard)-1);
}
static esp_err_t api_log(httpd_req_t *r) {
    httpd_resp_set_type(r,"application/json");
    httpd_resp_set_hdr(r,"Cache-Control","no-store");
    unsigned next,count;
    portENTER_CRITICAL(&log_lock); next=log_next; count=log_count; portEXIT_CRITICAL(&log_lock);
    if(httpd_resp_sendstr_chunk(r,"[")!=ESP_OK)return ESP_FAIL;
    for(unsigned i=0;i<count;i++){
        dns_entry e;
        portENTER_CRITICAL(&log_lock); e=logs[(next+49-i)%50]; portEXIT_CRITICAL(&log_lock);
        char buf[400]; snprintf(buf,sizeof(buf),"%s{\"domain\":\"%s\",\"ip\":\"%s\",\"sec\":%u,\"kind\":\"%s\"}",i?",":"",e.domain,e.ip,e.sec,e.probe?"check":"blocked");
        if(httpd_resp_sendstr_chunk(r,buf)!=ESP_OK)return ESP_FAIL;
    }
    if(httpd_resp_sendstr_chunk(r,"]")!=ESP_OK)return ESP_FAIL;
    return httpd_resp_sendstr_chunk(r,NULL);
}
static void name_key(const uint8_t *m,char *key){
    snprintf(key,15,"d%02x%02x%02x%02x%02x%02x",m[0],m[1],m[2],m[3],m[4],m[5]);
}
static esp_err_t api_name(httpd_req_t *r){
    char buf[64]={0}; if(r->content_len<19||r->content_len>=sizeof(buf))return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"invalid name");
    int p=0; while(p<r->content_len){int n=httpd_req_recv(r,buf+p,r->content_len-p);if(n<=0)return ESP_FAIL;p+=n;}
    if(buf[17]!='\n')return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"invalid MAC");
    unsigned a[6]; if(sscanf(buf,"%2x:%2x:%2x:%2x:%2x:%2x",&a[0],&a[1],&a[2],&a[3],&a[4],&a[5])!=6)return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"invalid MAC");
    uint8_t m[6];for(int i=0;i<6;i++)m[i]=a[i];
    for(int i=18;i<p;i++)if(!isalnum((unsigned char)buf[i])&&buf[i]!=' '&&buf[i]!='-'&&buf[i]!='_'&&buf[i]!='.')return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"use letters, numbers or spaces");
    wifi_sta_list_t list={0};esp_wifi_ap_get_sta_list(&list);bool found=false;for(int i=0;i<list.num;i++)if(!memcmp(m,list.sta[i].mac,6))found=true;
    if(!found)return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"client not connected");
    char key[15];name_key(m,key);nvs_handle_t h;
    if(nvs_open("names",NVS_READWRITE,&h)!=ESP_OK)return ESP_FAIL;
    esp_err_t e=nvs_set_str(h,key,buf+18);if(e==ESP_OK)e=nvs_commit(h);nvs_close(h);
    if(e!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"save failed");
    return httpd_resp_sendstr(r,"ok");
}
static esp_err_t api_status(httpd_req_t *r) {
    wifi_sta_list_t list={0};
    if(esp_wifi_ap_get_sta_list(&list)!=ESP_OK)
        return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"client list unavailable");
    wifi_sta_mac_ip_list_t ips={0};
    if (esp_wifi_ap_get_sta_list_with_ip(&list,&ips)!=ESP_OK) ips.num=0;
    char out[2048];
    int p=snprintf(out,sizeof(out),"{\"nintendo\":%lu,\"blocked\":%lu,\"checks\":%lu,\"uptime\":%llu,\"heap\":%lu,\"clients\":[",
        (unsigned long)atomic_load(&nintendo_queries),(unsigned long)atomic_load(&blocked_queries),(unsigned long)atomic_load(&http_checks),
        (unsigned long long)(esp_timer_get_time()/1000000),(unsigned long)esp_get_free_heap_size());
    for(int i=0;i<list.num;i++) {
        uint8_t *m=list.sta[i].mac;
        char key[15],name[48]={0}; name_key(m,key); nvs_handle_t nh; if(nvs_open("names",NVS_READONLY,&nh)==ESP_OK){size_t sz=sizeof(name); if(nvs_get_str(nh,key,name,&sz)!=ESP_OK)name[0]=0; nvs_close(nh);}
        char ip[16]=""; for(int j=0;j<ips.num;j++)if(!memcmp(ips.sta[j].mac,m,6))inet_ntop(AF_INET,&ips.sta[j].ip.addr,ip,sizeof(ip));
        int n=snprintf(out+p,sizeof(out)-p,"%s{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"rssi\":%d,\"name\":\"%s\",\"age\":%d,\"ip\":\"%s\"}",i?",":"",m[0],m[1],m[2],m[3],m[4],m[5],list.sta[i].rssi,name,client_seconds(m),ip);
        if(n<0 || n>=(int)sizeof(out)-p-2) return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"status overflow");
        p+=n;
    }
    memcpy(out+p,"]}",3);
    httpd_resp_set_type(r,"application/json");
    httpd_resp_set_hdr(r,"Cache-Control","no-store");
    return httpd_resp_send(r,out,p+2);
}
static esp_err_t http_handler(httpd_req_t *r) {
    char host[128]="";
    if (httpd_req_get_hdr_value_str(r,"Host",host,sizeof(host))==ESP_OK) {
        char *port=strchr(host,':');
        if(port) *port=0;
        for(char *p=host;*p;p++) *p=(char)tolower((unsigned char)*p);
    }
    if(is_probe(host)) {
        atomic_fetch_add(&http_checks,1);
        /* N-Hole handles every HTTP method and URL path for these hosts. */
        int remaining=r->content_len; char buf[64];
        while(remaining>0) {
            int take=remaining>(int)sizeof(buf)?(int)sizeof(buf):remaining;
            int got=httpd_req_recv(r,buf,take);
            if(got<=0) break;
            remaining-=got;
        }
        httpd_resp_set_status(r,"200 OK");
        httpd_resp_set_hdr(r,"X-Organization","Nintendo");
        httpd_resp_set_hdr(r,"Cache-Control","no-store");
        httpd_resp_set_type(r,"text/plain");
        if(r->method==HTTP_HEAD) return httpd_resp_send(r,NULL,0);
        return httpd_resp_send(r,"ok",2);
    }
    if(!strcmp(r->uri,"/api/log") && r->method==HTTP_GET) return api_log(r);
    if(!strcmp(r->uri,"/api/name") && r->method==HTTP_POST) return api_name(r);
    if(!strcmp(r->uri,"/api/status") && r->method==HTTP_GET) return api_status(r);
    if(!strcmp(r->uri,"/") && r->method==HTTP_GET)
        return status(r);
    return httpd_resp_send_err(r,HTTPD_404_NOT_FOUND,"not found");
}
static void event(void *arg,esp_event_base_t base,int32_t id,void *data){
    if(id==WIFI_EVENT_AP_STACONNECTED){
        wifi_event_ap_staconnected_t *e=data; int64_t now=esp_timer_get_time();
        portENTER_CRITICAL(&age_lock);int slot=-1;
        for(int i=0;i<4;i++){if(ages[i].active&&!memcmp(ages[i].mac,e->mac,6)){slot=i;break;}if(!ages[i].active&&slot<0)slot=i;}
        if(slot>=0){memcpy(ages[slot].mac,e->mac,6);ages[slot].since=now;ages[slot].active=true;}
        portEXIT_CRITICAL(&age_lock);ESP_LOGI(TAG,"Client joined");
    }else if(id==WIFI_EVENT_AP_STADISCONNECTED){
        wifi_event_ap_stadisconnected_t *e=data;
        portENTER_CRITICAL(&age_lock);for(int i=0;i<4;i++)if(ages[i].active&&!memcmp(ages[i].mac,e->mac,6))ages[i].active=false;
        portEXIT_CRITICAL(&age_lock);ESP_LOGI(TAG,"Client left");
    }
}
void app_main(void){
    ESP_LOGI(TAG,"Switch Offline AP " FW_VERSION " - AP only, no upstream Wi-Fi or NAT");
    esp_err_t e=nvs_flash_init();if(e==ESP_ERR_NVS_NO_FREE_PAGES||e==ESP_ERR_NVS_NEW_VERSION_FOUND){ESP_ERROR_CHECK(nvs_flash_erase());e=nvs_flash_init();}ESP_ERROR_CHECK(e);
    ESP_ERROR_CHECK(esp_netif_init());ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_t *ap=esp_netif_create_default_wifi_ap();
    ESP_ERROR_CHECK(esp_netif_dhcps_stop(ap));
    esp_netif_dns_info_t dns={0};dns.ip.type=ESP_IPADDR_TYPE_V4;dns.ip.u_addr.ip4.addr=inet_addr("192.168.4.1");
    ESP_ERROR_CHECK(esp_netif_set_dns_info(ap,ESP_NETIF_DNS_MAIN,&dns));
    uint8_t offer=1;ESP_ERROR_CHECK(esp_netif_dhcps_option(ap,ESP_NETIF_OP_SET,ESP_NETIF_DOMAIN_NAME_SERVER,&offer,sizeof(offer)));
    ESP_ERROR_CHECK(esp_netif_dhcps_start(ap));
    wifi_init_config_t init=WIFI_INIT_CONFIG_DEFAULT();ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT,ESP_EVENT_ANY_ID,event,NULL));
    wifi_config_t cfg={0};strcpy((char*)cfg.ap.ssid,ssid);strcpy((char*)cfg.ap.password,password);cfg.ap.ssid_len=strlen(ssid);cfg.ap.channel=6;cfg.ap.max_connection=4;cfg.ap.authmode=WIFI_AUTH_WPA2_PSK;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP,&cfg));ESP_ERROR_CHECK(esp_wifi_start());
    xTaskCreate(dns_task,"dns",4096,NULL,5,NULL);
    httpd_config_t hc=HTTPD_DEFAULT_CONFIG();hc.stack_size=8192;hc.uri_match_fn=httpd_uri_match_wildcard;httpd_handle_t h=NULL;ESP_ERROR_CHECK(httpd_start(&h,&hc));
    httpd_uri_t all={.uri="/*",.method=HTTP_ANY,.handler=http_handler};
    ESP_ERROR_CHECK(httpd_register_uri_handler(h,&all));
    ESP_LOGI(TAG,FW_VERSION " AP ready: %s at 192.168.4.1",ssid);
}
