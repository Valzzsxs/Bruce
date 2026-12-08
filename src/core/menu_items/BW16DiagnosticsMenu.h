#pragma once
#if defined(ARDUINO_M5STACK_CARDPUTER)
#include <MenuItemInterface.h>
#include <modules/bw16/BW16Diagnostics.h>

class BW16DiagnosticsMenu : public MenuItemInterface {
public:
    BW16DiagnosticsMenu() : MenuItemInterface("BW16 5G") {}
    void optionsMenu() override;
    void drawIcon(float scale) override;
    bool hasTheme() override { return false; }
    const String& themePath() override {
        static const String none;
        return none;
    }

private:
    bool scanNetworks(BW16Diagnostics& bw16);
    void showAPDetails(const BW16AccessPoint& point);
    void showResults(BW16Diagnostics& bw16);
    void showAPMenu(BW16Diagnostics& bw16, const BW16AccessPoint& point);
};
#endif
