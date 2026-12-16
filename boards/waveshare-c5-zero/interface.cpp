#include "hal/device.h"
#include "hal/inputs/buttons.h"
#include <globals.h>
#include <interface.h>

#define BOOT_BUTTON_PIN 28

static DeviceButtons buttonsCfg() {
    DeviceButtons cfg;
    cfg.btn1 = BOOT_BUTTON_PIN;
    return cfg;
}

void _setup_gpio() {
    bruceConfigPins.i2c_bus = {(gpio_num_t)8, (gpio_num_t)9};
    bruceConfigPins.uart_bus = {(gpio_num_t)12, (gpio_num_t)11};   // rx, tx
    bruceConfigPins.gps_bus = {(gpio_num_t)12, (gpio_num_t)11};    // rx, tx
    bruceConfigPins.badusb_bus = {(gpio_num_t)12, (gpio_num_t)11}; // rx, tx

    bruceConfigPins.irTx = 1;
    bruceConfigPins.irRx = 0;
    bruceConfigPins.rfTx = 1;
    bruceConfigPins.rfRx = 0;

    // Default external SPI bus: sck, miso, mosi, cs. All pins can be remapped.
    bruceConfigPins.outer_bus = {(gpio_num_t)6, (gpio_num_t)5, (gpio_num_t)4, (gpio_num_t)3};
    bruceConfigPins.SDCARD_bus = bruceConfigPins.outer_bus;
    bruceConfigPins.PN532_bus = bruceConfigPins.outer_bus;

    bruceConfig.startupApp = "WebUI";
    hal_buttons_init(buttonsCfg(), 1);
}

void _setBrightness(uint8_t brightval) {}

void InputHandler(void) { hal_buttons_poll_1(buttonsCfg()); }
