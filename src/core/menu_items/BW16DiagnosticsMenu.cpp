#include "BW16DiagnosticsMenu.h"
#if defined(ARDUINO_M5STACK_CARDPUTER)
#include <core/settings.h>
#include <core/display.h>

namespace {
bool cancelled() { return check(EscPress); }

Option inactiveItem(const char* label) {
    Option item(label, []() {});
    item.enabled = false;
    return item;
}

void showStopResult(BW16Diagnostics::Result result) {
    if (result == BW16Diagnostics::Result::Ok) displayInfo("Stop command sent", true);
    else if (result == BW16Diagnostics::Result::InvalidPins) displayError("Check UART pins", true);
    else displayError("Stop not sent", true);
}

void showResult(BW16Diagnostics::Result r) {
    switch (r) {
        case BW16Diagnostics::Result::Ok: displaySuccess("BW16 replied", true); break;
        case BW16Diagnostics::Result::InvalidPins: displayError("Check UART pins", true); break;
        case BW16Diagnostics::Result::Timeout: displayError("BW16 no response", true); break;
        case BW16Diagnostics::Result::Failed: displayError("BW16 scan failed", true); break;
        case BW16Diagnostics::Result::Cancelled: break;
    }
}

void scanProgress(uint32_t elapsed) {
    const int width = tftWidth - 40;
    const int y = tftHeight / 2 + 20;
    if (width <= 4) return;
    const uint32_t bounded = elapsed > 5000 ? 5000 : elapsed;
    tft.drawRect(20, y, width, 10, bruceConfig.priColor);
    tft.fillRect(22, y + 2, (width - 4) * bounded / 5000, 6, bruceConfig.secColor);
}
}

void BW16DiagnosticsMenu::drawIcon(float scale) {
    // Original 1.14 BW16 icon layout.
    clearIconArea();
    const int x = iconCenterX;
    const int y = iconCenterY;
    const int large = static_cast<int>(scale * 7.0f);
    const int small = static_cast<int>(scale > 2.5f ? scale : 2.5f);
    tft.setTextSize(large > 0 ? large : 1);
    tft.setTextColor(bruceConfig.priColor, bruceConfig.bgColor);
    tft.drawCentreString("5G", x, y - static_cast<int>(15 * scale), 1);
    tft.setTextSize(small);
    tft.drawCentreString("Hz", x, y + static_cast<int>(10 * scale), 1);
}

void BW16DiagnosticsMenu::optionsMenu() {
    BW16Diagnostics bw16;
    bool ready = false;
    for (;;) {
        bool back = false;
        const String status = String(ready ? "Ready" : "Check BW16") +
                              " | APs: " + String(bw16.results().size());
        std::vector<Option> menu = {
            {"Scan Networks", [&]() { ready = scanNetworks(bw16); }},
            {"Show AP List", [&]() { showResults(bw16); }},
            inactiveItem("Deauth All (off)"),
            {"Stop All Deauths", [&]() { showStopResult(bw16.stopAllDeauths()); }},
            {"Module Status", [&]() {
                drawMainBorderWithTitle("BW16 status");
                const auto result = bw16.status(cancelled);
                ready = result == BW16Diagnostics::Result::Ok;
                showResult(result);
            }},
            {"UART Pins", [&]() {
                const auto oldPins = bruceConfigPins.uart_bus;
                setUARTPinsMenu(bruceConfigPins.uart_bus);
                if (oldPins.rx != bruceConfigPins.uart_bus.rx || oldPins.tx != bruceConfigPins.uart_bus.tx)
                    bw16.clearResults();
                ready = false;
            }},
            {"Back", [&]() { back = true; }}
        };
        if (loopOptions(menu, MENU_TYPE_SUBMENU, status.c_str()) == -1 || back || returnToMenu) break;
    }
}

bool BW16DiagnosticsMenu::scanNetworks(BW16Diagnostics& bw16) {
    drawMainBorderWithTitle("Scanning...");
    tft.drawCentreString("Scanning...", tftWidth / 2, tftHeight / 2 - 20, 1);
    const auto result = bw16.scan(cancelled, scanProgress);
    if (result == BW16Diagnostics::Result::Ok) showResults(bw16);
    else showResult(result);
    return result == BW16Diagnostics::Result::Ok;
}

void BW16DiagnosticsMenu::showResults(BW16Diagnostics& bw16) {
    const auto& points = bw16.results();
    if (points.empty()) {
        displayInfo("No APs Found", true);
        return;
    }
    for (;;) {
        bool back = false;
        std::vector<Option> rows;
        for (const auto& point : points) {
            const String ssid = point.ssid.length() ? point.ssid : String("<hidden>");
            const String label = ssid + " (" + String(point.rssi) + ")";
            rows.emplace_back(label, [this, &bw16, point]() { showAPMenu(bw16, point); });
        }
        rows.emplace_back("Back", [&]() { back = true; });
        if (loopOptions(rows, MENU_TYPE_SUBMENU, "Select AP") == -1 || back || returnToMenu) break;
    }
}

void BW16DiagnosticsMenu::showAPMenu(BW16Diagnostics& bw16, const BW16AccessPoint& point) {
    const String ssid = point.ssid.length() ? point.ssid : String("<hidden>");
    for (;;) {
        bool back = false;
        Option stop("Deauth Stop", [&]() { showStopResult(bw16.stopDeauth(point)); });
        stop.enabled = point.index >= 0;
        std::vector<Option> actions = {
            {"AP Details", [&]() { showAPDetails(point); }},
            inactiveItem("Deauth Start (off)"),
            stop,
            {"Back", [&]() { back = true; }}
        };
        if (loopOptions(actions, MENU_TYPE_SUBMENU, ssid.c_str()) == -1 || back || returnToMenu) break;
    }
}

void BW16DiagnosticsMenu::showAPDetails(const BW16AccessPoint& point) {
    const String ssid = point.ssid.length() ? point.ssid : String("<hidden>");
    drawMainBorderWithTitle(ssid);
    tft.setTextSize(1);
    tft.setTextColor(bruceConfig.priColor, bruceConfig.bgColor);
    tft.setCursor(12, tftHeight / 3);
    tft.println("Ch: " + String(point.channel));
    tft.println("BSSID: " + point.bssid);
    tft.println("Sec: " + String(point.security));
    tft.println("RSSI: " + String(point.rssi) + " dBm");
    tft.println("Press any key to return");
    delay(200);
    while (!check(AnyKeyPress)) delay(10);
}
#endif

// Original 1.14 menu callbacks from extras/bw16/src/core/menu_items/BW16Menu.cpp (reference only).
//             {"Deauth All", [this]() {
//                 bw16.deauthAll();
//                 long start = millis();
//                 while(millis() - start < 1000) {
//                      bw16.loop();
//                      delay(10);
//                 }
//                 displaySuccess("Deauth All Sent");
//             }, false, bw16_tick, this},
//
//             {"Deauth Start", [this, index]() {
//                 bw16.deauthStart(index);
//                 displaySuccess("Deauth Started");
//                 delay(500);
//             }, false, bw16_tick, this},
