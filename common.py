"""
common.py - Settings and message format shared by the sensor and the server.

Packet sent over the (simulated) network, all fields big-endian:

    | sensor_id (2 bytes) | counter (4 bytes) | ciphertext (6 bytes) | tag (16 bytes) |
      |____ associated data (AD) ____|
      sent in clear, but protected by the tag

* The AD (sensor ID + counter) is NOT secret: the server needs it to know
  which patient the reading belongs to. Ascon still authenticates it, so an
  attacker cannot move a reading to another patient or change its order.
* The nonce is not sent. Both sides build it from sensor_id and counter,
  so each message gets a fresh nonce without needing a random number
  generator on the sensor (saves energy and avoids weak-randomness bugs).
* The 6-byte plaintext = heart rate (1 byte, bpm) + SpO2 placeholder (1 byte)
  + timestamp (4 bytes, seconds).
"""
import struct

HOST = "127.0.0.1"          # everything runs on this laptop
PORT = 50007

# DEMO ONLY: in a real hospital each sensor gets its own random key at
# manufacture / registration, stored in the sensor and in the server's key store.
SENSOR_KEYS = {
    101: bytes.fromhex("8f3a1c7e52d94b06a1e27c5d93f0b468"),
    102: bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
}

HEADER = struct.Struct(">HI")       # sensor_id, counter
PAYLOAD = struct.Struct(">BBI")     # heart_rate, spo2, timestamp


def make_nonce(sensor_id, counter):
    """16-byte nonce = 'HR' marker (2) + sensor_id (2) + 8 zero bytes + counter (4)."""
    return b"HR" + struct.pack(">H", sensor_id) + bytes(8) + struct.pack(">I", counter)


def frame(data):
    """Prefix a packet with its length so the receiver knows where it ends."""
    return struct.pack(">H", len(data)) + data


def read_frame(sock):
    """Read one length-prefixed packet from a socket (None when closed)."""
    head = _recv_exact(sock, 2)
    if head is None:
        return None
    (length,) = struct.unpack(">H", head)
    return _recv_exact(sock, length)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf
