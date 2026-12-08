#include "BW16Diagnostics.h"
#if defined(ARDUINO_M5STACK_CARDPUTER)
#include <globals.h>
#include <driver/gpio.h>
#include <limits.h>

namespace {
int scanIndex(const String& fields, int end) {
    int index = 0;
    for (int i = 0; i < end; ++i) {
        const int digit = fields[i] - '0';
        if (digit < 0 || digit > 9 || index > (INT_MAX - digit) / 10) return -1;
        index = index * 10 + digit;
    }
    return index;
}
}

bool BW16Diagnostics::open() {
    const auto rx = bruceConfigPins.uart_bus.rx;
    const auto tx = bruceConfigPins.uart_bus.tx;
    if (!GPIO_IS_VALID_GPIO(rx) || !GPIO_IS_VALID_OUTPUT_GPIO(tx) || rx == tx) return false;
    // Never repurpose display-board I2C or the SD card's pins.
    if (bruceConfigPins.sys_i2c.checkConflict(rx) || bruceConfigPins.sys_i2c.checkConflict(tx) ||
        bruceConfigPins.SDCARD_bus.checkConflict(rx) || bruceConfigPins.SDCARD_bus.checkConflict(tx)) {
        return false;
    }
    received_ = complete_ = failed_ = overflow_ = false;
    line_ = "";
    serial_.begin(115200, SERIAL_8N1, rx, tx);
    open_ = true;
    while (serial_.available()) serial_.read();
    return true;
}

void BW16Diagnostics::close() {
    if (open_) {
        serial_.end();
        open_ = false;
    }
}

void BW16Diagnostics::poll() {
    // Bound the number of bytes processed per iteration and the line length.
    for (int n = 0; n < 512 && serial_.available(); ++n) {
        int value = serial_.read();
        if (value < 0) break;
        if (value == '\n') {
            if (!overflow_) parse(line_);
            line_ = "";
            overflow_ = false;
        } else if (value != '\r' && !overflow_) {
            if (line_.length() < 256) line_ += static_cast<char>(value);
            else overflow_ = true;
        }
    }
}

void BW16Diagnostics::parse(const String& line) {
    if (!line.startsWith("BRUCE_RESP:")) return;
    const String response = line.substring(11);
    received_ = true;
    if (response.startsWith("SCAN_FAILED")) {
        failed_ = true;
    } else if (response.startsWith("SCAN_SUCCESS") || response.startsWith("SCAN_COMPLETE")) {
        complete_ = true;
    } else if (response.startsWith("SCAN_RESULT:COUNT=")) {
        if (response.substring(18).toInt() == 0) complete_ = true;
    } else if (response.startsWith("AP:") && points_.size() < 64) {
        const String fields = response.substring(3);
        int p[5];
        p[0] = fields.indexOf('|');
        if (p[0] < 1) return;
        for (int i = 1; i < 5; ++i) {
            p[i] = fields.indexOf('|', p[i - 1] + 1);
            if (p[i] < 0) return;
        }
        BW16AccessPoint ap;
        ap.index = scanIndex(fields, p[0]);
        ap.ssid = fields.substring(p[0] + 1, p[1]);
        ap.bssid = fields.substring(p[1] + 1, p[2]);
        ap.channel = fields.substring(p[2] + 1, p[3]).toInt();
        ap.security = fields.substring(p[3] + 1, p[4]).toInt();
        ap.rssi = fields.substring(p[4] + 1).toInt();
        if (ap.channel >= 1 && ap.channel <= 196 && ap.rssi <= 0 && ap.rssi >= -127) {
            points_.push_back(ap);
        }
    }
}

BW16Diagnostics::Result BW16Diagnostics::stopDeauth(const BW16AccessPoint& point) {
    if (point.index < 0) return Result::Failed;
    return sendStop(&point);
}

BW16Diagnostics::Result BW16Diagnostics::stopAllDeauths() { return sendStop(nullptr); }

BW16Diagnostics::Result BW16Diagnostics::sendStop(const BW16AccessPoint* point) {
    if (!open()) return Result::InvalidPins;
    const String command = point ? String("BRUCE:DEAUTH_STOP,") + String(point->index)
                                 : String("BRUCE:DEAUTH_STOP_ALL");
    const size_t written = serial_.println(command);
    serial_.flush();
    close();
    // The legacy module protocol does not guarantee a stop acknowledgement.
    return written == command.length() + 2 ? Result::Ok : Result::Failed;
}

BW16Diagnostics::Result BW16Diagnostics::status(bool (*cancel)()) {
    if (!open()) return Result::InvalidPins;
    serial_.println("BRUCE:GET_STATUS");
    const uint32_t start = millis();
    while (millis() - start < 2000 && !received_) {
        if (cancel && cancel()) { close(); return Result::Cancelled; }
        poll();
        delay(10);
    }
    const Result result = received_ ? Result::Ok : Result::Timeout;
    close();
    return result;
}

BW16Diagnostics::Result BW16Diagnostics::scan(bool (*cancel)(), void (*progress)(uint32_t)) {
    if (!open()) return Result::InvalidPins;
    points_.clear();
    serial_.println("BRUCE:SCAN,5000");
    const uint32_t start = millis();
    uint32_t doneAt = 0;
    while (millis() - start < 8000) {
        if (progress) progress(millis() - start);
        if (cancel && cancel()) { close(); return Result::Cancelled; }
        poll();
        if (failed_) { close(); return Result::Failed; }
        if (complete_) {
            if (!doneAt) {
                doneAt = millis();
            } else if (millis() - doneAt >= 700) break;
        }
        delay(10);
    }
    const Result result = (complete_ || !points_.empty()) ? Result::Ok : Result::Timeout;
    close();
    return result;
}
#endif

// Original BW16 methods from 57846e6c3b, src/modules/bw16/BW16.cpp (reference only).
// void BW16::deauthAll() {
//     sendCommand("DEAUTH_ALL");
// }
//
// void BW16::deauthStart(int index) {
//     sendCommand("DEAUTH_START," + String(index));
// }
