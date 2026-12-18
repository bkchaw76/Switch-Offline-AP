#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <ctype.h>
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
        sendto(s,b,p,0,(struct sockaddr *)&peer,len);
    }
}
static esp_err_t status(httpd_req_t *r) {
    wifi_sta_list_t list={0}; esp_wifi_ap_get_sta_list(&list);
    char out[1024];
    int p=snprintf(out,sizeof(out),
        "Switch Offline AP v1.1\nNo upstream Wi-Fi or NAT\nClients: %d\n",list.num);
    for (int i=0;i<list.num && p<900;i++) {
        uint8_t *m=list.sta[i].mac;
        p+=snprintf(out+p,sizeof(out)-p,
            "%02x:%02x:%02x:%02x:%02x:%02x RSSI %d\n",
            m[0],m[1],m[2],m[3],m[4],m[5],list.sta[i].rssi);
    }
    httpd_resp_set_type(r,"text/plain");
    return httpd_resp_sendstr(r,out);
}
static esp_err_t http_handler(httpd_req_t *r) {
    char host[128]="";
    if (httpd_req_get_hdr_value_str(r,"Host",host,sizeof(host))==ESP_OK) {
        char *port=strchr(host,':');
        if(port) *port=0;
        for(char *p=host;*p;p++) *p=(char)tolower((unsigned char)*p);
    }
    if(is_probe(host)) {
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
