#!/usr/bin/env python3
"""Buka paket kunci (RSA-OAEP) di komputer pemohon.

Skrip ini sengaja berdiri sendiri (hanya butuh paket `cryptography`) dan
dijalankan LOKAL. Private key dan passphrase tidak pernah dikirim ke server.

Pemakaian:
    python scripts/unwrap_key.py --private-key kunci_privat_saya.pem
    # tempel paket kunci dari WhatsApp/email saat diminta, lalu Enter

    python scripts/unwrap_key.py -k kunci_privat_saya.pem --package-file paket.txt

Hasilnya adalah kunci simetris (Base64) untuk ditempel di halaman "Akses Saya".
"""

import argparse
import base64
import getpass
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# Harus sama dengan app/crypto/sharing.py.
_OAEP = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def unwrap(private_pem: bytes, passphrase: bytes, package_b64: str) -> bytes:
    private_key = serialization.load_pem_private_key(private_pem, passphrase)
    blob = base64.b64decode("".join(package_b64.split()), validate=True)
    return private_key.decrypt(blob, _OAEP)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-k", "--private-key", required=True, help="file .pem kunci privat")
    parser.add_argument("-p", "--package-file", help="file berisi paket kunci (default: tanya di terminal)")
    args = parser.parse_args()

    try:
        with open(args.private_key, "rb") as handle:
            private_pem = handle.read()
        if args.package_file:
            with open(args.package_file, "r", encoding="utf-8") as handle:
                package = handle.read()
        else:
            package = input("Tempel paket kunci: ")
        passphrase = getpass.getpass("Passphrase kunci privat: ").encode("utf-8")
        share_key = unwrap(private_pem, passphrase, package)
    except (OSError, ValueError, TypeError):
        # Pesan seragam: tidak membedakan passphrase salah, paket rusak, atau
        # kunci yang bukan pasangannya.
        print("Gagal membuka paket kunci.", file=sys.stderr)
        return 1

    print("\nKunci untuk ditempel di aplikasi:")
    print(base64.b64encode(share_key).decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
