"""
evaluate.py - Measures our Ascon-128 against the constraints of the hospital
scenario, on this laptop.

  1. Tamper detection: flip EVERY single bit of a sensor packet, plus many
     random multi-byte changes, and count how many the server rejects.
  2. Speed: time to encrypt one heart-rate reading and messages of growing
     size, compared with AES-128-GCM from the 'cryptography' library.
  3. Memory: peak memory used during one encryption, plus size of the
     cipher state and per-message overhead.
  4. Load on the sensor: how much CPU time per hour the sensor would spend
     on encryption at one reading per second (with this Python code).

Results are printed and saved to results/ (text summary + two graphs).
Run:  python evaluate.py
"""
import os
import random
import statistics
import time
import tracemalloc

import ascon128
from common import SENSOR_KEYS, HEADER, PAYLOAD, make_nonce
from server import HospitalServer

from cryptography.hazmat.primitives.ciphers.aead import AESGCM   # comparison only

RESULTS = os.path.join(os.path.dirname(__file__), "results")
os.makedirs(RESULTS, exist_ok=True)
random.seed(2026)
report = []


def out(text=""):
    print(text)
    report.append(text)


def sample_packet(sensor_id=101, counter=1):
    ad = HEADER.pack(sensor_id, counter)
    pt = PAYLOAD.pack(72, 98, 1796900000)
    return ad + ascon128.encrypt(SENSOR_KEYS[sensor_id], make_nonce(sensor_id, counter), ad, pt)


# ---------------------------------------------------------------------------
def tamper_test():
    out("1) TAMPER DETECTION")
    packet = sample_packet()
    total_bits = len(packet) * 8

    rejected = 0
    for bit in range(total_bits):
        server = HospitalServer(verbose=False)
        p = bytearray(packet)
        p[bit // 8] ^= 1 << (7 - bit % 8)
        if not server.handle_packet(bytes(p)):
            rejected += 1
    out(f"   Single-bit flips: {rejected} / {total_bits} changed packets rejected")

    trials, rejected_rand = 10000, 0
    for _ in range(trials):
        server = HospitalServer(verbose=False)
        p = bytearray(packet)
        for _ in range(random.randint(1, 8)):
            p[random.randrange(HEADER.size, len(p))] ^= random.randint(1, 255)
        if bytes(p) == packet or not server.handle_packet(bytes(p)):
            rejected_rand += 1
    out(f"   Random changes to ciphertext/tag: {rejected_rand} / {trials} rejected")

    server = HospitalServer(verbose=False)
    out(f"   Original (unchanged) packet accepted: {server.handle_packet(packet)}")
    out("   Chance an attacker guesses a valid tag: 1 in 2^128")
    out()


# ---------------------------------------------------------------------------
def time_it(fn, repeats):
    """Median time of one call, in microseconds."""
    samples = []
    for _ in range(5):
        t0 = time.perf_counter()
        for _ in range(repeats):
            fn()
        samples.append((time.perf_counter() - t0) / repeats * 1e6)
    return statistics.median(samples)


def speed_test():
    out("2) SPEED (median of 5 runs, microseconds per message)")
    key = os.urandom(16)
    nonce16, nonce12 = os.urandom(16), os.urandom(12)
    ad = HEADER.pack(101, 1)
    aes = AESGCM(key)

    reading = PAYLOAD.pack(72, 98, 1796900000)
    t_ascon = time_it(lambda: ascon128.encrypt(key, nonce16, ad, reading), 2000)
    t_ascon_dec = time_it(lambda: ascon128.decrypt(
        key, nonce16, ad, ascon128.encrypt(key, nonce16, ad, reading)), 1000) - t_ascon
    t_aes = time_it(lambda: aes.encrypt(nonce12, reading, ad), 20000)
    out(f"   One heart-rate reading (6 bytes):")
    out(f"     Ascon-128 (our pure Python) encrypt : {t_ascon:9.2f} us")
    out(f"     Ascon-128 (our pure Python) decrypt : {t_ascon_dec:9.2f} us")
    out(f"     AES-128-GCM (library, C/OpenSSL)    : {t_aes:9.2f} us")

    sizes = [8, 16, 32, 64, 128, 256, 512, 1024]
    rows = []
    out("   Message size vs time:")
    out("     bytes | Ascon (us) | AES-GCM (us) | Ascon throughput")
    for n in sizes:
        msg = os.urandom(n)
        ta = time_it(lambda: ascon128.encrypt(key, nonce16, ad, msg), max(50, 4000 // n))
        tg = time_it(lambda: aes.encrypt(nonce12, msg, ad), 20000)
        rows.append((n, ta, tg))
        out(f"     {n:5d} | {ta:10.1f} | {tg:12.2f} | {n / ta * 1e6 / 1024:8.1f} KB/s")
    out()
    return t_ascon, t_aes, rows


# ---------------------------------------------------------------------------
def memory_test():
    out("3) MEMORY")
    key, nonce = os.urandom(16), os.urandom(16)
    ad, pt = HEADER.pack(101, 1), PAYLOAD.pack(72, 98, 1796900000)
    ascon128.encrypt(key, nonce, ad, pt)                 # warm up
    tracemalloc.start()
    ascon128.encrypt(key, nonce, ad, pt)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    out(f"   Peak Python memory for one encryption : {peak} bytes")
    out("   Ascon-128 internal state              : 320 bits = 40 bytes (5 x 64-bit words)")
    out("   Ascon key material kept in memory     : 16 bytes (no key schedule)")
    out("   AES-128 expanded key schedule         : 176 bytes (11 round keys x 16 bytes)")
    out(f"   Packet size: {len(sample_packet())} bytes = 6 header + 6 data + 16 tag "
        f"(nonce is not sent, it is rebuilt from the counter)")
    out()


# ---------------------------------------------------------------------------
def sensor_load(t_ascon):
    out("4) LOAD ON THE SENSOR (1 reading per second)")
    per_hour = t_ascon * 3600 / 1e6
    out(f"   Encryption time per hour  : {per_hour:.3f} s  "
        f"({per_hour / 3600 * 100:.4f}% of the time)")
    out("   Permutation rounds per reading: 12 (init) + 6 (AD) + 12 (final) = 30")
    out("   Note: these times are for interpreted Python on a laptop. A real sensor runs")
    out("   compiled C; published benchmarks (see report Part A) are used for that.")
    out()


# ---------------------------------------------------------------------------
def make_graphs(t_ascon, t_aes, rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    n = [r[0] for r in rows]
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.plot(n, [r[1] for r in rows], marker="o", label="Ascon-128 (our Python code)")
    ax.plot(n, [r[2] for r in rows], marker="s", label="AES-128-GCM (library, C)")
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xlabel("Message size (bytes)")
    ax.set_ylabel("Encryption time (microseconds, log scale)")
    ax.set_title("Encryption time vs message size")
    ax.grid(True, which="both", alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS, "time_vs_size.png"), dpi=200)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6, 3.6))
    bars = ax.bar(["Ascon-128\n(our Python)", "AES-128-GCM\n(library, C)"],
                  [t_ascon, t_aes], color=["#3b6ea8", "#c0504d"])
    ax.bar_label(bars, fmt="%.1f us", padding=3)
    ax.set_ylim(0, max(t_ascon, t_aes) * 1.18)
    ax.set_ylabel("Time per reading (microseconds)")
    ax.set_title("Encrypting one 6-byte heart-rate reading")
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS, "time_per_reading.png"), dpi=200)
    plt.close(fig)
    out("Graphs saved: results/time_vs_size.png, results/time_per_reading.png")


def main():
    out("EVALUATION OF ASCON-128 FOR THE HOSPITAL SENSOR SCENARIO")
    out("=" * 60)
    tamper_test()
    t_ascon, t_aes, rows = speed_test()
    memory_test()
    sensor_load(t_ascon)
    make_graphs(t_ascon, t_aes, rows)
    with open(os.path.join(RESULTS, "evaluation_results.txt"), "w") as f:
        f.write("\n".join(report) + "\n")


if __name__ == "__main__":
    main()
