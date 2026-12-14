"""
sensor.py - Simulated battery-powered heart-rate sensor (no real hardware).

Creates heart-rate readings, encrypts each one with Ascon-128 and sends it
to the server over localhost.

Optional --attack mode simulates an attacker on the network who changes
some packets on the way (flips a bit in the ciphertext, the tag, or the
sensor ID) or replays an old packet. The server must reject all of these.

Run (server must already be running in another terminal):
    python sensor.py                       # normal readings
    python sensor.py --attack              # with an attacker in the middle
    python sensor.py --sensor 102 --count 5 --show-steps
"""
import argparse
import random
import socket
import time

import ascon128
from common import (HOST, PORT, SENSOR_KEYS, HEADER, PAYLOAD,
                    make_nonce, frame)


class HeartRateSensor:
    def __init__(self, sensor_id, start_counter=1):
        self.sensor_id = sensor_id
        self.key = SENSOR_KEYS[sensor_id]
        self.counter = start_counter      # never reused -> nonce never reused
        self.heart_rate = random.randint(68, 80)

    def read_heart_rate(self):
        """Simulated reading: small random walk around a normal resting rate."""
        self.heart_rate = max(50, min(140, self.heart_rate + random.randint(-3, 3)))
        spo2 = random.randint(95, 99)
        return self.heart_rate, spo2, int(time.time())

    def make_packet(self, show_steps=False):
        hr, spo2, ts = self.read_heart_rate()
        plaintext = PAYLOAD.pack(hr, spo2, ts)
        ad = HEADER.pack(self.sensor_id, self.counter)
        nonce = make_nonce(self.sensor_id, self.counter)
        ct_tag = ascon128.encrypt(self.key, nonce, ad, plaintext, trace=show_steps)
        packet = ad + ct_tag
        if show_steps:
            print(f"    plaintext : {plaintext.hex()}  (HR={hr}, SpO2={spo2}, time={ts})")
            print(f"    nonce     : {nonce.hex()}")
            print(f"    AD        : {ad.hex()}  (sensor {self.sensor_id}, counter {self.counter})")
            print(f"    ciphertext: {ct_tag[:-16].hex()}")
            print(f"    tag       : {ct_tag[-16:].hex()}")
        self.counter += 1
        return packet, hr


def attacker(packet, i, history):
    """Simulated man-in-the-middle: changes some packets. Returns (packet, action)."""
    p = bytearray(packet)
    if i == 2:
        p[HEADER.size] ^= 0x01            # flip 1 bit of the ciphertext
        return bytes(p), "flipped 1 bit in the CIPHERTEXT (tries to change the heart rate)"
    if i == 3:
        p[-1] ^= 0x80                     # flip 1 bit of the tag
        return bytes(p), "flipped 1 bit in the TAG"
    if i == 4:
        p[5] ^= 0x10                      # change the counter in the (clear) header
        return bytes(p), "changed the COUNTER in the unencrypted header"
    if i == 5 and history:
        return history[0], "REPLAYED an old packet"
    if i == 6:
        sid, ctr = HEADER.unpack(packet[:HEADER.size])
        other = 101 if sid != 101 else 102  # another real, registered patient sensor
        p[:HEADER.size] = HEADER.pack(other, ctr + 100)
        return bytes(p), f"changed SENSOR ID {sid} -> {other} (tries to file the reading under another patient)"
    return packet, None


def run_sensor(sensor_id=101, count=6, attack=False, show_steps=False, delay=0.3):
    sensor = HeartRateSensor(sensor_id)
    history = []
    with socket.create_connection((HOST, PORT)) as sock:
        for i in range(1, count + 1):
            packet, hr = sensor.make_packet(show_steps=show_steps)
            history.append(packet)
            sent, action = (attacker(packet, i, history) if attack else (packet, None))
            print(f"[SENSOR {sensor_id}] reading #{i}: heart rate {hr} bpm -> "
                  f"sent {len(sent)}-byte encrypted packet")
            if action:
                print(f"[ATTACKER] {action}")
            sock.sendall(frame(sent))
            time.sleep(delay)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Simulated heart-rate sensor")
    ap.add_argument("--sensor", type=int, default=101, choices=sorted(SENSOR_KEYS))
    ap.add_argument("--count", type=int, default=6)
    ap.add_argument("--attack", action="store_true", help="simulate an attacker")
    ap.add_argument("--show-steps", action="store_true", help="print Ascon intermediate steps")
    args = ap.parse_args()
    run_sensor(args.sensor, args.count, args.attack, args.show_steps)
