#pragma once

#if defined(ARDUINO_M5STACK_CARDPUTER)
#include <Arduino.h>
#include <HardwareSerial.h>
#include <vector>

struct BW16AccessPoint {
    int index = -1; // BW16's scan identifier, independent of the displayed row.
    String ssid;
    String bssid;
    int channel = 0;
    int rssi = 0;
    int security = 0;
};

class BW16Diagnostics {
public:
    enum class Result { Ok, InvalidPins, Timeout, Failed, Cancelled };
    ~BW16Diagnostics() { close(); }
    Result status(bool (*cancel)() = nullptr);
    Result scan(bool (*cancel)() = nullptr, void (*progress)(uint32_t) = nullptr);
    Result stopDeauth(const BW16AccessPoint& point);
    Result stopAllDeauths();
    void clearResults() { points_.clear(); }
    const std::vector<BW16AccessPoint>& results() const { return points_; }

private:
    HardwareSerial serial_{2};
    bool open_ = false;
    bool received_ = false;
    bool complete_ = false;
    bool failed_ = false;
    bool overflow_ = false;
    String line_;
    std::vector<BW16AccessPoint> points_;
    bool open();
    void close();
    Result sendStop(const BW16AccessPoint* point);
    void poll();
    void parse(const String& line);
};
#endif
