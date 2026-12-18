#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
#include <stdatomic.h>
#include "esp_timer.h"
static atomic_uint blocked_queries, http_checks;
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "esp_system.h"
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
        if (!probe) atomic_fetch_add(&blocked_queries,1);
        sendto(s,b,p,0,(struct sockaddr *)&peer,len);
    }
}
static const char dashboard[] = "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta charset=\"utf-8\"><title>Switch Offline</title><style> *{box-sizing:border-box}body{background:#101318;color:#e5e7eb;font:15px system-ui,sans-serif;margin:0}main{max-width:640px;margin:auto;padding:20px}h1{font-size:25px;margin:0}h2{font-size:16px;margin:24px 0 12px}small{color:#a4adba}section,.tile{background:#191e26;border:1px solid #29313d;border-radius:14px;padding:16px;margin:12px 0}.green{color:#4ade80}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}.grid.two{grid-template-columns:repeat(2,1fr)}.tile{margin:0;padding:12px}.value{font-size:22px;font-weight:700;display:block}.device{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:14px 0;border-bottom:1px solid #29313d}.device:last-child{border:0}.device small{display:block;overflow-wrap:anywhere}.right{text-align:right;white-space:nowrap}.bar{display:inline-block;width:4px;margin-left:3px;border-radius:2px;background:#4ade80}.dim{background:#394353}.line{display:flex;justify-content:space-between;padding:7px 0}footer{text-align:center;margin:22px 0;color:#a4adba;font-size:12px}</style></head><body><main><h1>Switch Offline</h1><small>ESP32 Access Point · v1.2</small><section><strong class=\"green\">Offline protection</strong><p>No upstream Wi-Fi or NAT configured</p><small>Local gateway · 192.168.4.1</small></section><div class=\"grid\"><div class=\"tile\"><span class=\"value\" id=\"count\">—</span><small>Clients</small></div><div class=\"tile\"><span class=\"value\">2.4 GHz</span><small>Wi-Fi band</small></div><div class=\"tile\"><span class=\"value\">6</span><small>Channel</small></div></div><h2>Connected devices</h2><section id=\"devices\">Loading…</section><h2>DNS activity</h2><div class=\"grid two\"><div class=\"tile\"><span class=\"value\" id=\"blocked\">—</span><small>Blocked DNS queries</small></div><div class=\"tile\"><span class=\"value\" id=\"checks\">—</span><small>HTTP connectivity checks</small></div></div><h2>System information</h2><section><div class=\"line\"><small>Firmware</small><span>v1.2</span></div><div class=\"line\"><small>Uptime</small><span id=\"uptime\">—</span></div><div class=\"line\"><small>Free heap</small><span id=\"heap\">—</span></div><div class=\"line\"><small>Network mode</small><span>AP only</span></div></section><footer id=\"state\">Refreshing every 5 seconds</footer></main><script>const el=id=>document.getElementById(id);const names={'80:d2:e5:75:03:37':'Nintendo Switch OLED','c0:a4:cf:56:f7:98':'Nintendo Switch 2','5e:45:5d:78:31:8d':'iPhone (known MAC)'};async function refresh(){try{const r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)throw Error();const d=await r.json();el('count').textContent=d.clients.length;el('blocked').textContent=d.blocked;el('checks').textContent=d.checks;el('uptime').textContent=Math.floor(d.uptime/3600)+'h '+Math.floor(d.uptime%3600/60)+'m '+d.uptime%60+'s';el('heap').textContent=Math.round(d.heap/1024)+' KB';el('devices').replaceChildren();for(const c of d.clients){const row=document.createElement('div');row.className='device';const left=document.createElement('div');const name=document.createElement('strong');name.textContent=names[c.mac]||'Unknown device';const mac=document.createElement('small');mac.textContent=c.mac;left.append(name,mac);const right=document.createElement('div');right.className='right';const bars=document.createElement('div');const level=c.rssi>=-60?4:c.rssi>=-70?3:c.rssi>=-80?2:1;for(let i=0;i<4;i++){const b=document.createElement('i');b.className='bar'+(i>=level?' dim':'');b.style.height=(5+i*4)+'px';bars.append(b)}const signal=document.createElement('small');signal.textContent=c.rssi+' dBm';right.append(bars,signal);row.append(left,right);el('devices').append(row)}if(!d.clients.length)el('devices').textContent='No connected devices';el('state').textContent='Live · Refreshing every 5 seconds'}catch(e){el('state').textContent='Status unavailable · Retrying'}finally{setTimeout(refresh,5000)}}refresh();</script></body></html>";
static esp_err_t status(httpd_req_t *r) {
    httpd_resp_set_type(r,"text/html; charset=utf-8");
    httpd_resp_set_hdr(r,"Cache-Control","no-store");
    return httpd_resp_send(r,dashboard,sizeof(dashboard)-1);
}
static esp_err_t api_status(httpd_req_t *r) {
    wifi_sta_list_t list={0};
    if(esp_wifi_ap_get_sta_list(&list)!=ESP_OK)
        return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"client list unavailable");
    char out[1024];
    int p=snprintf(out,sizeof(out),"{\"blocked\":%lu,\"checks\":%lu,\"uptime\":%llu,\"heap\":%lu,\"clients\":[",
        (unsigned long)atomic_load(&blocked_queries),(unsigned long)atomic_load(&http_checks),
        (unsigned long long)(esp_timer_get_time()/1000000),(unsigned long)esp_get_free_heap_size());
    for(int i=0;i<list.num;i++) {
        uint8_t *m=list.sta[i].mac;
        int n=snprintf(out+p,sizeof(out)-p,"%s{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"rssi\":%d}",i?",":"",m[0],m[1],m[2],m[3],m[4],m[5],list.sta[i].rssi);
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
    if(!strcmp(r->uri,"/api/status") && r->method==HTTP_GET) return api_status(r);
    if(!strcmp(r->uri,"/") && r->method==HTTP_GET)
        return status(r);
    return httpd_resp_send_err(r,HTTPD_404_NOT_FOUND,"not found");
}
static void event(void *arg,esp_event_base_t base,int32_t id,void *data){if(id==WIFI_EVENT_AP_STACONNECTED)ESP_LOGI(TAG,"Client joined");if(id==WIFI_EVENT_AP_STADISCONNECTED)ESP_LOGI(TAG,"Client left");}
void app_main(void){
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
    httpd_config_t hc=HTTPD_DEFAULT_CONFIG();hc.uri_match_fn=httpd_uri_match_wildcard;httpd_handle_t h=NULL;ESP_ERROR_CHECK(httpd_start(&h,&hc));
    httpd_uri_t all={.uri="/*",.method=HTTP_ANY,.handler=http_handler};
    ESP_ERROR_CHECK(httpd_register_uri_handler(h,&all));
    ESP_LOGI(TAG,"AP ready: %s at 192.168.4.1",ssid);
}
