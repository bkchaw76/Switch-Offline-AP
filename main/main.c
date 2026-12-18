#include <stdio.h>
#include <string.h>
#include <stdint.h>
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
static void dns_task(void *arg) {
    int s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(53),.sin_addr.s_addr=htonl(INADDR_ANY)};
    if(s<0 || bind(s,(struct sockaddr*)&local,sizeof(local))<0){ESP_LOGE(TAG,"DNS bind failed"); if(s>=0)close(s);vTaskDelete(NULL);return;}
    uint8_t b[512];
    while(1){struct sockaddr_in peer; socklen_t len=sizeof(peer); int n=recvfrom(s,b,sizeof(b),0,(struct sockaddr*)&peer,&len);
        if(n<12 || (b[2]&128) || b[4]!=0 || b[5]!=1)continue;
        int p=12; while(p<n && b[p] && b[p]<=63 && p+1+b[p]<n)p+=1+b[p];
        if(p>=n || b[p]!=0 || p+5>n)continue;
        p++; unsigned type=(b[p]<<8)|b[p+1], cls=(b[p+2]<<8)|b[p+3]; p+=4;
        // Only the connectivity-check host gets a local address; everything else NXDOMAIN.
        static const uint8_t check[]={5,'c','t','e','s','t',3,'c','d','n',8,'n','i','n','t','e','n','d','o',3,'n','e','t',0};
        int match=(p-16==(int)sizeof(check) && !memcmp(b+12,check,sizeof(check)) && cls==1);
        b[2]=0x81; b[3]=match?0x80:0x83; memset(b+6,0,6);
        if(match && type==1 && p+16<=(int)sizeof(b)){const uint8_t a[]={0xc0,0x0c,0,1,0,1,0,0,0,0,0,4,192,168,4,1};memcpy(b+p,a,sizeof(a));p+=sizeof(a);b[7]=1;}
        sendto(s,b,p,0,(struct sockaddr*)&peer,len);
    }
}
static esp_err_t check(httpd_req_t *r);
static esp_err_t status(httpd_req_t *r){
    char host[80]; if(httpd_req_get_hdr_value_str(r,"Host",host,sizeof(host))==ESP_OK && !strcmp(host,"ctest.cdn.nintendo.net"))return check(r);
    wifi_sta_list_t list={0};esp_wifi_ap_get_sta_list(&list);
    char out[1024];int p=snprintf(out,sizeof(out),"Switch Offline AP v1.0\nNo upstream Wi-Fi or NAT\nClients: %d\n",list.num);
    for(int i=0;i<list.num && p<900;i++){uint8_t *m=list.sta[i].mac;p+=snprintf(out+p,sizeof(out)-p,"%02x:%02x:%02x:%02x:%02x:%02x RSSI %d\n",m[0],m[1],m[2],m[3],m[4],m[5],list.sta[i].rssi);}
    httpd_resp_set_type(r,"text/plain");return httpd_resp_sendstr(r,out);
}
static esp_err_t check(httpd_req_t *r){httpd_resp_set_hdr(r,"X-Organization","Nintendo");httpd_resp_set_type(r,"text/plain");return httpd_resp_sendstr(r,"ok");}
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
    httpd_config_t hc=HTTPD_DEFAULT_CONFIG();httpd_handle_t h=NULL;ESP_ERROR_CHECK(httpd_start(&h,&hc));
    httpd_uri_t root={.uri="/",.method=HTTP_GET,.handler=status};
    httpd_uri_t test={.uri="/test",.method=HTTP_GET,.handler=check};
    ESP_ERROR_CHECK(httpd_register_uri_handler(h,&root));ESP_ERROR_CHECK(httpd_register_uri_handler(h,&test));
    ESP_LOGI(TAG,"AP ready: %s at 192.168.4.1",ssid);
}
