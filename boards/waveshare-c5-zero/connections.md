# Waveshare ESP32-C5-Zero

Bruce target for both the ESP32-C5-Zero and pin-lined ESP32-C5-Zero-M. The
board uses an ESP32-C5HF4 with 4 MB flash, no PSRAM or display, one WS2812 RGB
LED on GPIO27, and a BOOT button on GPIO28. Bruce starts its WebUI by default;
connect over Wi-Fi to use it.

The 4 MB partition layout reserves a 0x3D0000-byte factory app and 128 KB for
LittleFS, leaving room for the firmware while retaining storage for settings
and user files.

The initial GPIO choices in `interface.cpp` are defaults only and can be
changed in **Config > Set Device pins**. Waveshare's GPIO example lists GPIO0
through GPIO12 and GPIO23 through GPIO25 for user wiring; GPIO27 is used by the
onboard LED and GPIO28 by BOOT. The IR/RF menus expose only the documented
user-wiring pins.

References:

- [Waveshare ESP32-C5-Zero documentation](https://docs.waveshare.com/ESP32-C5-Zero/)
- [Waveshare ESP32-C5-Zero examples](https://github.com/waveshareteam/ESP32-C5-Zero)
