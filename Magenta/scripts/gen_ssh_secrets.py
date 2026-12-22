#!/usr/bin/env python3
"""
Generate or update a local Magenta/config/wifi_secrets.h (ignored by git) with:
  - A persistent ECDSA P-256 SSH host private key (reused if output file already exists,
    unless --rotate-hostkey is explicitly passed!)
  - Your Wi-Fi SSID/password
  - Your OpenSSH ECDSA P-256 public key (default: ~/.ssh/id_magenta_ecdsa.pub)

Usage:
  python3 Magenta/scripts/gen_ssh_secrets.py --ssid "MyWiFi" --pass "MyPass" \
      [--pubkey ~/.ssh/id_magenta_ecdsa.pub] [--user magenta] [--rotate-hostkey] \
      [--out Magenta/config/wifi_secrets.h]
"""
import argparse
import os
import re
import secrets
import sys

# NIST P-256 group order n
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
HOSTKEY_RE = re.compile(r'#define\s+SSH_HOST_KEY_P256_PRIV_HEX\s+"([0-9a-fA-F]{64})"')


def c_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def gen_p256_scalar_hex() -> str:
    while True:
        val = secrets.randbelow(P256_N - 1) + 1
        if 1 <= val < P256_N:
            return f"{val:064x}"


def read_existing_hostkey(path: str):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            m = HOSTKEY_RE.search(f.read())
        return m.group(1).lower() if m else None
    except OSError:
        return None


def main():
    parser = argparse.ArgumentParser(description="Generate local Magenta/config/wifi_secrets.h")
    parser.add_argument("--ssid", default="", help="Wi-Fi SSID")
    parser.add_argument("--pass", dest="password", default="", help="Wi-Fi WPA2 password")
    parser.add_argument("--user", default="magenta", help="SSH username (default: magenta)")
    parser.add_argument("--pubkey", default=os.path.expanduser("~/.ssh/id_magenta_ecdsa.pub"),
                        help="Path to OpenSSH ecdsa-sha2-nistp256 .pub file")
    parser.add_argument("--rotate-hostkey", action="store_true",
                        help="Force generating a new SSH host key even if output file already has one")
    parser.add_argument("--out", default="Magenta/config/wifi_secrets.h",
                        help="Output header path (default: Magenta/config/wifi_secrets.h)")
    args = parser.parse_args()

    pubkey_line = ""
    if args.pubkey:
        if not os.path.exists(args.pubkey):
            print(
                f"Warning: public key file '{args.pubkey}' not found; SSH_AUTHORIZED_KEY_P256 will be empty.\n"
                f"  Create one with: ssh-keygen -t ecdsa -b 256 -f ~/.ssh/id_magenta_ecdsa",
                file=sys.stderr,
            )
        else:
            with open(args.pubkey, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            parts = raw.split()
            if len(parts) >= 2 and parts[0] == "ecdsa-sha2-nistp256":
                pubkey_line = f"{parts[0]} {parts[1]}"
            else:
                print(
                    f"Warning: {args.pubkey} is not an ecdsa-sha2-nistp256 key; leaving SSH_AUTHORIZED_KEY_P256 empty.",
                    file=sys.stderr,
                )

    existing_key = None if args.rotate_hostkey else read_existing_hostkey(args.out)
    if existing_key:
        host_priv_hex = existing_key
        key_note = "reused existing persistent ECDSA P-256 host key"
    else:
        host_priv_hex = gen_p256_scalar_hex()
        key_note = "generated new persistent ECDSA P-256 host key"

    content = f"""/* Auto-generated local secrets (DO NOT COMMIT — excluded by .gitignore) */
#ifndef MAGENTA_WIFI_SECRETS_H
#define MAGENTA_WIFI_SECRETS_H

#define WIFI_SSID                  "{c_escape(args.ssid)}"
#define WIFI_PASSWORD              "{c_escape(args.password)}"

#define SSH_PORT                   22U
#define SSH_USERNAME               "{c_escape(args.user)}"
#define SSH_HOST_KEY_P256_PRIV_HEX "{host_priv_hex}"
#define SSH_AUTHORIZED_KEY_P256    "{c_escape(pubkey_line)}"

#define SSH_ALLOW_PASSWORD         0
#define SSH_PASSWORD               ""

#endif /* MAGENTA_WIFI_SECRETS_H */
"""
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception:
        os.close(fd)
        raise
    print(f"Wrote {args.out} (mode 0600, {key_note}).")


if __name__ == "__main__":
    main()
