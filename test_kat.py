"""
test_kat.py - Check our Ascon-128 against ALL official test vectors.

The file test_vectors/LWC_AEAD_KAT_128_128.txt is the official Known Answer
Test (KAT) file for Ascon-128 v1.2, from the Ascon designers' reference
repository (github.com/ascon/ascon-c, tag v1.2.8, crypto_aead/ascon128v12).
It holds 1089 cases: every combination of 0..32 bytes plaintext and
0..32 bytes associated data.

For each case we check that:
  1. encrypt() gives exactly the expected CT (ciphertext + tag)
  2. decrypt() gives back the original plaintext
"""
import os
import ascon128

KAT_FILE = os.path.join(os.path.dirname(__file__), "test_vectors", "LWC_AEAD_KAT_128_128.txt")


def load_kat(path):
    cases, case = [], {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                if case:
                    cases.append(case)
                    case = {}
                continue
            name, _, value = line.partition("=")
            case[name.strip()] = value.strip()
    if case:
        cases.append(case)
    return cases


def main():
    cases = load_kat(KAT_FILE)
    passed = 0
    failed = []
    for c in cases:
        key = bytes.fromhex(c["Key"])
        nonce = bytes.fromhex(c["Nonce"])
        pt = bytes.fromhex(c["PT"])
        ad = bytes.fromhex(c["AD"])
        expected = bytes.fromhex(c["CT"])

        ct = ascon128.encrypt(key, nonce, ad, pt)
        ok = (ct == expected)
        try:
            ok = ok and ascon128.decrypt(key, nonce, ad, ct) == pt
        except ascon128.AuthenticationError:
            ok = False
        if ok:
            passed += 1
        else:
            failed.append(c["Count"])

    # Show a few cases in full so they can be compared by eye in the demo
    print("Sample official test vectors:")
    for idx in (0, 1, 33, len(cases) - 1):
        c = cases[idx]
        ct = ascon128.encrypt(bytes.fromhex(c["Key"]), bytes.fromhex(c["Nonce"]),
                              bytes.fromhex(c["AD"]), bytes.fromhex(c["PT"]))
        print(f"  Count {c['Count']:>4}: PT={c['PT'] or '(empty)'}  AD={c['AD'] or '(empty)'}")
        print(f"     expected CT = {c['CT']}")
        print(f"     our CT      = {ct.hex().upper()}   "
              f"{'MATCH' if ct.hex().upper() == c['CT'] else 'DIFFERENT'}")

    print(f"\nResult: {passed} / {len(cases)} official test vectors passed")
    if failed:
        print("Failed counts:", failed[:20])
    return len(failed) == 0


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
