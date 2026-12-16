# Waveshare ESP32-C5-Zero

Bruce target for both the ESP32-C5-Zero and pin-lined ESP32-C5-Zero-M. The
board uses an ESP32-C5HF4 with 4 MB flash, no PSRAM, one WS2812 RGB LED on
GPIO27, and a BOOT button on GPIO28. The optional Waveshare 1.9-inch
170x320 ST7789 SPI LCD connects as follows:

| LCD pin | ESP32-C5-Zero |
| --- | --- |
| VCC | 3V3 |
| GND | GND |
| DIN / SDA | GPIO7 (MOSI) |
| CLK / SCL | GPIO6 (SCLK) |
| CS | GPIO0 |
| DC | GPIO1 |
| RST / RES | GPIO2 |
| BL / BLK | 3V3 |

GPIO3 is reserved in the firmware as the SPI MISO input required by the
ESP32-C5 TFT_eSPI backend; the write-only LCD has no MISO wire.
Bruce starts its WebUI by default; connect over Wi-Fi to use it.

The 4 MB partition layout reserves a 0x3D0000-byte factory app and 128 KB for
LittleFS, leaving room for the firmware while retaining storage for settings
and user files.

The LCD GPIO mapping matches the `waveshare-c5-zero` firmware environment.
Waveshare's GPIO example lists GPIO0 through GPIO12 and GPIO23 through GPIO25
for user wiring; GPIO27 is used by the onboard LED and GPIO28 by BOOT. RF,
RFID, IR, FM, and NRF24 features are disabled in this environment to reduce
firmware and runtime memory use.

References:

- [Waveshare ESP32-C5-Zero documentation](https://docs.waveshare.com/ESP32-C5-Zero/)
- [Waveshare ESP32-C5-Zero examples](https://github.com/waveshareteam/ESP32-C5-Zero)
