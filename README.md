# Ascon-128 for Hospital Heart-Rate Sensors

**Information Security Semester Project — Fall 2026** *(Project 1: Lightweight Cryptography for IoT Devices)*  
**Group:** Khawaja Usman Shabbir, Abu Bakar Ahmed

A from-scratch, pure-Python implementation of **Ascon-128 v1.2** (the NIST Lightweight Cryptography competition winner) applied to a simulated hospital IoT monitoring system. A simulated battery-powered heart-rate sensor encrypts patient vitals and streams them over localhost TCP to a simulated hospital server, complete with replay protection, a simulated network attacker, official NIST/Ascon Known Answer Test (KAT) verification, and a performance/security evaluation suite.

---

## Why Ascon-128 for IoT Medical Sensors?

Wearable medical sensors have tight CPU, memory, and battery constraints, yet patient telemetry requires:
1. **Confidentiality** — eavesdroppers on the network cannot read heart-rate or SpO2 values.
2. **Integrity & Authenticity** — any tampering with the encrypted payload or the unencrypted header (e.g., changing a heart-rate value or swapping a patient's `sensor_id`) is immediately detected.
3. **Replay Protection** — an attacker cannot re-send an old valid reading to mask a current emergency.

**Ascon-128** is an **AEAD (Authenticated Encryption with Associated Data)** cipher built on a **320-bit sponge/duplex permutation** (`5 × 64-bit` words `x0..x4`). Unlike AES-GCM, it requires no 176-byte expanded key schedule, uses only a 40-byte internal state and 16-byte key, and combines encryption and authentication in a single pass.

---

## How It Works

### 1. Packet Format & Deterministic Nonce (`common.py`)
Each reading is sent as a 28-byte packet (prefixed with a 2-byte big-endian length for TCP framing):

```text
| sensor_id (2B) | counter (4B) | ciphertext (6B) | tag (16B) |
|_______ Associated Data _______|___ Encrypted ___|__ Seal ___|
```

- **Associated Data (AD, 6 bytes):** `sensor_id` + `counter` are sent in plaintext so the server knows which patient key to look up and which counter to check, while still being authenticated by Ascon's tag.
- **Encrypted Payload (6 bytes):** `heart_rate` (1B, bpm) + `SpO2` (1B, %) + `timestamp` (4B, Unix seconds).
- **Deterministic Nonce (16 bytes):** Built on both sides as `b"HR" + sensor_id (2B) + 8 zero bytes + counter (4B)`. Because `counter` strictly increments per message, the nonce never repeats without needing a hardware RNG or transmitting 16 extra bytes per packet.
- **Replay Protection (`server.py`):** The server tracks `last_counter` per `sensor_id` and rejects any packet with `counter <= last_counter` before decrypting.

### 2. Ascon-128 Four Phases (`ascon128.py`)
`ascon128.py` uses only built-in Python (`MASK64 = 0xFFFFFFFFFFFFFFFF`, bitwise shifts/rotations, and `int.from_bytes` / `to_bytes`):
1. **Initialisation (`_initialise`):** Loads `S = [IV, K0, K1, N0, N1]`, runs 12 permutation rounds (`p^12`), and XORs `K0, K1` into `S[3], S[4]`.
2. **Associated Data (`_process_ad`):** Pads AD (`0x80 || 0x00...` to 8-byte blocks), absorbs each block into `S[0]` with `p^6`, and applies domain separation (`S[4] ^= 1`).
3. **Encryption / Decryption (`encrypt` / `decrypt`):** XORs 8-byte plaintext blocks into `S[0]` (which directly becomes the ciphertext block) with `p^6` between blocks.
4. **Finalisation (`_finalise`):** XORs `K0, K1` into `S[1], S[2]`, runs `p^12`, and outputs the 16-byte tag `(S[3] ^ K0) || (S[4] ^ K1)`. `decrypt` compares tags using constant-time-style XOR accumulation (`diff |= a ^ b`) and raises `AuthenticationError` on mismatch.

---

## Requirements

- **Python 3.9+**
- Optional packages (only needed for `evaluate.py` to compare against `AES-128-GCM` and plot graphs):
  ```bash
  pip install -r requirements.txt
  ```
- `ascon128.py` itself has **zero external dependencies**.

---

## Project Structure

| File | Purpose |
|---|---|
| `ascon128.py` | Pure-Python Ascon-128 v1.2 AEAD implementation (`permutation`, `_initialise`, `_process_ad`, `encrypt`, `decrypt`, `_finalise`) |
| `test_kat.py` | Verifies `ascon128.py` against all 1,089 official Known Answer Test vectors |
| `test_vectors/LWC_AEAD_KAT_128_128.txt` | Official Ascon-128 v1.2 KAT file (`github.com/ascon/ascon-c`, tag `v1.2.8`) |
| `common.py` | Shared 28-byte packet layout, deterministic nonce builder, TCP framing, and demo `SENSOR_KEYS` |
| `server.py` | Simulated hospital server: validates `sensor_id`, blocks replayed counters, verifies tags, and decrypts readings |
| `sensor.py` | Simulated heart-rate sensor; `--attack` simulates 5 MITM attacks (ciphertext bit-flip, tag bit-flip, counter tamper, replay, sensor ID swap) |
| `run_demo.py` | End-to-end single-window demo running server, normal sensor traffic, and simulated attacks |
| `evaluate.py` | Benchmarks tamper detection, speed vs. `AES-128-GCM`, memory usage, and sensor CPU load; outputs to `results/` |
| `results/` | Generated `evaluation_results.txt`, `time_per_reading.png`, and `time_vs_size.png` |

---

## How to Run

### Quick Commands (Single Terminal)
```bash
python ascon128.py      # Step-by-step trace of one encryption (official KAT Count 1)
python test_kat.py      # Verify all 1,089 official Ascon-128 v1.2 test vectors
python run_demo.py      # Full demo: trace + normal sensor + simulated attacker + summary
python evaluate.py      # Run tamper, speed, memory, and sensor-load benchmarks (~1 min)
```

### Two-Terminal Client/Server Mode
Start the hospital server in Terminal 1:
```bash
python server.py
```
Run a sensor in Terminal 2:
```bash
python sensor.py --show-steps             # Normal readings with Ascon state trace
python sensor.py --sensor 102 --attack    # Simulate MITM attacker modifying/replaying packets
python sensor.py --sensor 102 --count 10  # Send 10 readings from sensor 102
```
Stop the server with `Ctrl+C`.

---

## Recorded Evaluation Highlights (`results/evaluation_results.txt`)

- **Tamper Detection:** `224 / 224` single-bit flips (every bit of a 28-byte packet) rejected; `10,000 / 10,000` random multi-byte ciphertext/tag modifications rejected.
- **Memory & Overhead:** `892 bytes` peak Python memory for one encryption; 40-byte cipher state and 16-byte key (vs. 176-byte AES-128 expanded key schedule); 28-byte total packet size.
- **Speed & Sensor Load:** `80.62 us` encrypt / `79.08 us` decrypt per 6-byte reading in pure interpreted Python (`0.290 s/hour`, or `0.0081%` CPU time at 1 reading/sec, running 30 permutation rounds per reading).

---

## Notes

- Keys in `common.py` (`SENSOR_KEYS`) are for demonstration only; production sensors must each be provisioned with a unique random key.
- Patient vitals are randomly generated; no real patient data is used.
- Speed comparisons in `evaluate.py` contrast **interpreted pure Python** (Ascon-128) against **compiled C/OpenSSL with hardware AES instructions** (`AES-128-GCM`).
