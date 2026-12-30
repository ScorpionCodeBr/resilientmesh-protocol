# Hardware Field-Test Kit — Heltec WiFi LoRa 32 V3 (Brazil ANATEL AU915)

When physical LoRa radios are unavailable in CI, `tests/test_lora_brazil_sim.py` validates the exact AU915 Brazil propagation model (`915–928 MHz`, `SF7–SF12`, path-loss, duty-cycle, and packet collision bounds).

When you are ready to run a real 2-node field test, this turnkey kit gets two radios talking in under 5 minutes.

## Minimum Bill of Materials (BOM)
- **2x Heltec WiFi LoRa 32 V3** (ESP32-S3 + SX1262, **915 MHz** version — ~R\$ 90–130 each in Brazil)
- **2x 915 MHz SMA antennas** (never power-on TX without an antenna attached!)
- **2x USB-C data cables**

## Flash & Field Test (5 Minutes)
1. Install PlatformIO (`pip install platformio`).
2. Flash both boards with the AU915 bridge firmware:
   ```bash
   cd hardware/heltec_v3_au915
   pio run -t upload
   ```
3. Verify `{"event":"ready","region":"AU915_BR","freq_mhz":916.8,"sf":10}` on serial (`115200` baud).
4. Record RSSI/SNR at 100 m, 500 m, and 1.5 km urban line-of-sight and compare against `tests/test_lora_brazil_sim.py`.
