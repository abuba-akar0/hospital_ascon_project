"""
server.py - Simulated hospital server.

Listens on localhost, receives encrypted packets from sensors, and for each one:
  1. reads the sensor ID and counter (associated data)
  2. rejects replays (counter must be larger than the last one seen)
  3. decrypts + verifies with Ascon-128; a changed packet fails the tag check
  4. stores accepted readings, logs rejected ones

Run:  python server.py
"""
import socket
import time

import ascon128
from common import (HOST, PORT, SENSOR_KEYS, HEADER, PAYLOAD,
                    make_nonce, read_frame)


class HospitalServer:
    def __init__(self, verbose=True):
        self.last_counter = {}      # sensor_id -> highest counter accepted
        self.accepted = []          # (sensor_id, counter, heart_rate, spo2, timestamp)
        self.rejected = []          # (sensor_id, counter, reason)
        self.verbose = verbose

    def handle_packet(self, packet):
        """Process one packet. Returns True if accepted, False if rejected."""
        if len(packet) < HEADER.size + ascon128.TAG_SIZE:
            return self._reject(None, None, "packet too short")
        ad = packet[:HEADER.size]
        sensor_id, counter = HEADER.unpack(ad)
        body = packet[HEADER.size:]

        key = SENSOR_KEYS.get(sensor_id)
        if key is None:
            return self._reject(sensor_id, counter, "unknown sensor")
        if counter <= self.last_counter.get(sensor_id, -1):
            return self._reject(sensor_id, counter, "replayed / old counter")

        try:
            plaintext = ascon128.decrypt(key, make_nonce(sensor_id, counter), ad, body)
        except ascon128.AuthenticationError:
            return self._reject(sensor_id, counter, "TAG MISMATCH - packet was changed")

        heart_rate, spo2, ts = PAYLOAD.unpack(plaintext)
        self.last_counter[sensor_id] = counter
        self.accepted.append((sensor_id, counter, heart_rate, spo2, ts))
        if self.verbose:
            print(f"[SERVER] ACCEPTED  sensor {sensor_id} #{counter:<3} "
                  f"heart rate = {heart_rate} bpm, SpO2 = {spo2}%  "
                  f"(time {time.strftime('%H:%M:%S', time.localtime(ts))})")
        return True

    def _reject(self, sensor_id, counter, reason):
        self.rejected.append((sensor_id, counter, reason))
        if self.verbose:
            print(f"[SERVER] REJECTED  sensor {sensor_id} #{counter}: {reason}")
        return False

    def serve(self, ready_event=None, stop_after_connections=None):
        """Accept sensor connections on localhost and process their packets."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((HOST, PORT))
            srv.listen()
            if self.verbose:
                print(f"[SERVER] listening on {HOST}:{PORT}")
            if ready_event:
                ready_event.set()
            served = 0
            while stop_after_connections is None or served < stop_after_connections:
                conn, _ = srv.accept()
                with conn:
                    while True:
                        packet = read_frame(conn)
                        if packet is None:
                            break
                        self.handle_packet(packet)
                served += 1


if __name__ == "__main__":
    try:
        HospitalServer().serve()
    except KeyboardInterrupt:
        print("\n[SERVER] stopped")
