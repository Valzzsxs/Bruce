#include "BW16DiagnosticsMenu.h"
#if defined(ARDUINO_M5STACK_CARDPUTER)
#include <core/settings.h>
#include <core/display.h>

namespace {
bool cancelled() { return check(EscPress); }

void showResult(BW16Diagnostics::Result r) {
    switch (r) {
        case BW16Diagnostics::Result::Ok: displaySuccess("BW16 replied", true); break;
        case BW16Diagnostics::Result::InvalidPins: displayError("Check UART pins", true); break;
        case BW16Diagnostics::Result::Timeout: displayError("BW16 no response", true); break;
        case BW16Diagnostics::Result::Failed: displayError("BW16 scan failed", true); break;
        case BW16Diagnostics::Result::Cancelled: break;
    }
}
}

void BW16DiagnosticsMenu::drawIcon(float scale) {
    clearIconArea();
    int size = static_cast<int>(scale * 4);
    if (size < 1) size = 1;
    tft.setTextSize(size);
    tft.setTextColor(bruceConfig.priColor, bruceConfig.bgColor);
    tft.drawCentreString("5G", iconCenterX, iconCenterY - 4 * size, 1);
}

void BW16DiagnosticsMenu::optionsMenu() {
    BW16Diagnostics bw16;
    for (;;) {
        bool back = false;
        std::vector<Option> menu = {
            {"Module status", [&]() {
                drawMainBorderWithTitle("BW16 status");
                showResult(bw16.status(cancelled));
            }},
            {"Scan networks", [&]() {
                drawMainBorderWithTitle("Scanning BW16...");
                const auto result = bw16.scan(cancelled);
                if (result == BW16Diagnostics::Result::Ok) showResults(bw16.results());
                else showResult(result);
            }},
            {"UART pins", [&]() { setUARTPinsMenu(bruceConfigPins.uart_bus); }},
            {"Back", [&]() { back = true; }}
        };
        if (loopOptions(menu, MENU_TYPE_SUBMENU, "BW16 Diagnostics") == -1 || back || returnToMenu) break;
    }
}

void BW16DiagnosticsMenu::showResults(const std::vector<BW16AccessPoint>& points) {
    if (points.empty()) {
        displayInfo("No networks found", true);
        return;
    }
    for (;;) {
        bool back = false;
        std::vector<Option> rows;
        for (const auto& point : points) {
            String ssid = point.ssid.length() ? point.ssid : String("<hidden>");
            const String title = ssid + " (" + String(point.rssi) + "dBm)";
            rows.emplace_back(title, [point, ssid]() {
                const String details = "CH " + String(point.channel) + " | RSSI " +
                    String(point.rssi) + " dBm";
                drawMainBorderWithTitle(ssid);
                displayInfo(details, true);
            });
        }
        rows.emplace_back("Back", [&]() { back = true; });
        if (loopOptions(rows, MENU_TYPE_SUBMENU, "BW16 networks") == -1 || back || returnToMenu) break;
    }
}
#endif
