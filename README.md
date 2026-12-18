# Switch Offline AP v1.1 (experimental)
Original ESP32-WROOM-32U, assumed 4 MB flash. Attach a suitable 2.4 GHz antenna before powering. No station mode, NAT or upstream network. This is ordinary Wi-Fi, not Nintendo LDN.

## Build
Create a GitHub repository and upload this entire tree including `.github/workflows/build.yml` (git push recommended). Open Actions > Build ESP32 firmware. Download and extract the artifact after a successful run. Alternatively use ESP-IDF v5.4.2: `idf.py set-target esp32 && idf.py build` then `idf.py -p PORT flash`.

## Flash on Windows
Install Python and USB serial driver if needed. Find COM port in Device Manager. In the extracted artifact folder run `powershell -ExecutionPolicy Bypass -File .\Flash.ps1 -Port COM4` (replace COM4). Existing firmware is overwritten; back it up first if needed. Hold BOOT while resetting if automatic bootloader entry fails.

## Connect
SSID Switch-Offline, password SwitchLocal2026, gateway/DNS 192.168.4.1. Change credentials in main/main.c before building if desired. Status page http://192.168.4.1 shows associated MAC addresses and RSSI. Serial log 115200 baud. DNS resolves `ctest.cdn.nintendo.net`, `ctest.srv.nintendo.net`, and `conntest.nintendowifi.net` to 192.168.4.1 and serves a local HTTP 200 OK response (`X-Organization: Nintendo`, body `ok`) for any HTTP path on those hosts. Other Nintendo DNS queries are sinkholed to 0.0.0.0 / ::; unrelated domains return NXDOMAIN. Status page remains available at http://192.168.4.1. These behaviors are adapted from SeanHeuc/Civ-Autoloader's N-Hole design; this is an ordinary Wi-Fi AP, not a Civ VII exploit installer. No external DNS forwarding. No editable web settings in this initial version.

## Test before relying on it
Connect a PC to the AP, disable other network interfaces, check DHCP, ping 192.168.4.1, run `nslookup accounts.nintendo.com 192.168.4.1` (NXDOMAIN), `nslookup ctest.cdn.nintendo.net 192.168.4.1` (local IP), and verify external IP connections fail. Connect a second client and test local TCP connectivity. Then test Switch 2 association and persistence. Remove/disable other saved Wi-Fi networks on the console to prevent fallback. Do not bridge or share internet from a connected PC. A failed console connectivity check is still possible; Switch 2 hardware validation is pending. CI building verifies compilation only, not Wi-Fi behavior. It does not prevent installation of previously cached updates.

## Switch 2 connectivity test
1. Keep the ESP32 disconnected from Ethernet/other Wi-Fi uplinks (AP-only). Connect a phone or PC to `Switch-Offline` and open `http://192.168.4.1` to confirm the client monitor.
2. From a client using the ESP32 as DNS, check `ctest.cdn.nintendo.net`, `ctest.srv.nintendo.net`, and `conntest.nintendowifi.net`: each should resolve to `192.168.4.1`; `accounts.nintendo.com` should resolve to `0.0.0.0` / `::`, and unrelated domains should return NXDOMAIN.
3. For a diagnostic HTTP probe on a PC, use `curl -i -H 'Host: ctest.cdn.nintendo.net' http://192.168.4.1/any-path`; expect HTTP 200, `X-Organization: Nintendo`, and `ok`. Repeat with the other two hosts.
4. On the Switch 2, set DNS to Automatic when joining this SSID so DHCP offers `192.168.4.1`. If the console reports a connectivity error, check whether its MAC appears in the client monitor before and after the test. No uplink/NAT is ever enabled.

Reference: https://github.com/SeanHeuc/Civ-Autoloader/blob/main/packages/installer/esp32/main/nhole.c
