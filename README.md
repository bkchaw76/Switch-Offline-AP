# Switch Offline AP v1.0 (experimental)
Original ESP32-WROOM-32U, assumed 4 MB flash. Attach a suitable 2.4 GHz antenna before powering. No station mode, NAT or upstream network. This is ordinary Wi-Fi, not Nintendo LDN.

## Build
Create a GitHub repository and upload this entire tree including `.github/workflows/build.yml` (git push recommended). Open Actions > Build ESP32 firmware. Download and extract the artifact after a successful run. Alternatively use ESP-IDF v5.4.2: `idf.py set-target esp32 && idf.py build` then `idf.py -p PORT flash`.

## Flash on Windows
Install Python and USB serial driver if needed. Find COM port in Device Manager. In the extracted artifact folder run `powershell -ExecutionPolicy Bypass -File .\Flash.ps1 -Port COM4` (replace COM4). Existing firmware is overwritten; back it up first if needed. Hold BOOT while resetting if automatic bootloader entry fails.

## Connect
SSID Switch-Offline, password SwitchLocal2026, gateway/DNS 192.168.4.1. Change credentials in main/main.c before building if desired. Status page http://192.168.4.1 shows associated MAC addresses and RSSI. Serial log 115200 baud. DNS returns NXDOMAIN except ctest.cdn.nintendo.net, which resolves locally; HTTP probe response is experimental. No external DNS forwarding. No editable web settings in this initial version.

## Test before relying on it
Connect a PC to the AP, disable other network interfaces, check DHCP, ping 192.168.4.1, run `nslookup accounts.nintendo.com 192.168.4.1` (NXDOMAIN), `nslookup ctest.cdn.nintendo.net 192.168.4.1` (local IP), and verify external IP connections fail. Connect a second client and test local TCP connectivity. Then test Switch 2 association and persistence. Remove/disable other saved Wi-Fi networks on the console to prevent fallback. Do not bridge or share internet from a connected PC. A failed console connectivity check is possible; this firmware has not been tested on hardware or compiled in the authoring environment. It does not prevent installation of previously cached updates.
