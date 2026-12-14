"""
run_demo.py - Runs the whole hospital demo in one window.

Starts the server in the background, then:
  Part 1: a sensor sends readings normally, with Ascon steps shown for the first one
  Part 2: the same, with an attacker changing / replaying packets
and prints a summary of accepted and rejected packets.

Run:  python run_demo.py
"""
import threading
import time

from server import HospitalServer
from sensor import run_sensor, HeartRateSensor


def line(title):
    print("\n" + "=" * 78 + f"\n{title}\n" + "=" * 78)


def main():
    server = HospitalServer()
    ready = threading.Event()
    threading.Thread(target=server.serve, kwargs={"ready_event": ready,
                     "stop_after_connections": 2}, daemon=True).start()
    ready.wait()

    line("STEP-BY-STEP: encrypting one heart-rate reading with Ascon-128")
    HeartRateSensor(101).make_packet(show_steps=True)

    line("PART 1: sensor 101 sends readings normally")
    run_sensor(101, count=4, delay=0.2)
    time.sleep(0.3)

    line("PART 2: sensor 102 sends readings, an attacker changes packets on the way")
    run_sensor(102, count=7, attack=True, delay=0.2)
    time.sleep(0.3)

    line("SUMMARY")
    print(f"Accepted packets: {len(server.accepted)}")
    print(f"Rejected packets: {len(server.rejected)}")
    for sid, ctr, reason in server.rejected:
        print(f"   sensor {sid} #{ctr}: {reason}")


if __name__ == "__main__":
    main()
