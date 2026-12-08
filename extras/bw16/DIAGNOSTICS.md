# BW16 diagnostics on Bruce 1.17

The `bw16-cardputer-v1.17` branch adds a Cardputer menu called **BW16 5G** to
the Bruce 1.17 source tree. It uses a bounded UART diagnostic driver at 115200
baud, with the existing UART pin configuration. It supports module response
checks, a scan progress bar, a reusable AP list, and read-only AP details
(SSID, BSSID, channel, security, RSSI). The original 1.14 menu files under
`extras/bw16/src/core/menu_items/` are kept unchanged for reference. It does not send
deauthentication or other disruptive commands.

The companion BW16 firmware must support the existing BRUCE UART diagnostic
protocol. Select the appropriate UART RX/TX for your hardware in the menu.
Do not share pins with the SD card or system I2C. The physical module and display
have not been tested here.

The **Build Cardputer ADV - BW16 Diagnostics** workflow targets
`m5stack-cardputer` and uploads the merged binary produced by Bruce's existing
build script. A successful workflow run is required before flashing.
