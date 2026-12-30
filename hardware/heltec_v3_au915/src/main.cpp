// ResilientMesh Protocol — Heltec WiFi LoRa 32 V3 (ESP32-S3 + SX1262)
// Brazil ANATEL AU915 (915-928 MHz) serial-to-LoRa field-test transceiver bridge.
// Flash with PlatformIO: `pio run -t upload` inside hardware/heltec_v3_au915/

#include <Arduino.h>
#include <RadioLib.h>

// Heltec WiFi LoRa 32 V3 SX1262 pinout
static constexpr int PIN_LORA_NSS  = 8;
static constexpr int PIN_LORA_DIO1 = 14;
static constexpr int PIN_LORA_RST  = 12;
static constexpr int PIN_LORA_BUSY = 13;

SX1262 radio = new Module(PIN_LORA_NSS, PIN_LORA_DIO1, PIN_LORA_RST, PIN_LORA_BUSY);

void setup() {
  Serial.begin(115200);
  delay(500);
  int state = radio.begin(RMP_FREQ_MHZ, RMP_BANDWIDTH_KHZ, RMP_SF, 5, 0x34, RMP_TX_DBM);
  if (state != RADIOLIB_ERR_NONE) {
    Serial.printf("{\"event\":\"radio_init_error\",\"code\":%d}\n", state);
    while (true) { delay(1000); }
  }
  Serial.printf("{\"event\":\"ready\",\"region\":\"AU915_BR\",\"freq_mhz\":%.1f,\"sf\":%d}\n",
                (double)RMP_FREQ_MHZ, RMP_SF);
}

void loop() {
  // Forward newline-delimited hex frames from host Python/Rust node over LoRa
  if (Serial.available()) {
    String line = Serial.readStringUntil('\n');
    line.trim();
    if (line.length() > 0 && line.length() <= 440) {
      int tx = radio.transmit(line);
      Serial.printf("{\"event\":\"tx\",\"bytes\":%u,\"code\":%d}\n", (unsigned)line.length(), tx);
    }
  }
  // Poll for incoming LoRa frames and emit JSON with RSSI/SNR for host verification
  String rx;
  int state = radio.receive(rx, 50);
  if (state == RADIOLIB_ERR_NONE && rx.length() > 0) {
    Serial.printf("{\"event\":\"rx\",\"rssi\":%.1f,\"snr\":%.1f,\"payload\":\"%s\"}\n",
                  radio.getRSSI(), radio.getSNR(), rx.c_str());
  }
}
