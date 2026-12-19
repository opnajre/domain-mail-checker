#!/usr/bin/env python3
"""Domain Mail Checker - check if a domain can receive email.

Looks up MX and SPF (TXT) DNS records using only the Python standard
library (a small raw DNS query over UDP, no dnspython needed).

Usage:
    python3 domain_mail_checker.py example.com [more-domains...]
    python3 domain_mail_checker.py --json example.com
"""

import argparse
import json
import random
import socket
import struct
import sys
import urllib.parse
import urllib.request

DNS_SERVER = "8.8.8.8"
DNS_PORT = 53
TYPE_MX = 15
TYPE_TXT = 16


def build_query(domain, qtype):
    txid = random.randint(0, 65535)
    flags = 0x0100  # recursion desired
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
    qname = b""
    for label in domain.rstrip(".").split("."):
        encoded = label.encode("idna")
        qname += bytes([len(encoded)]) + encoded
    qname += b"\x00"
    question = qname + struct.pack(">HH", qtype, 1)  # class IN
    return txid, header + question


def read_name(data, offset):
    labels = []
    jumped = False
    jump_offset = None
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                jump_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (jump_offset if jumped else offset)


def dns_query(domain, qtype, timeout=5):
    txid, packet = build_query(domain, qtype)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (DNS_SERVER, DNS_PORT))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()

    rxid, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
    if rxid != txid:
        raise ValueError("DNS response ID mismatch")
    rcode = flags & 0x000F
    if rcode != 0:
        raise ValueError(f"DNS error code {rcode} (domain may not exist)")

    offset = 12
    for _ in range(qdcount):
        _, offset = read_name(data, offset)
        offset += 4

    answers = []
    for _ in range(ancount):
        _, offset = read_name(data, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        rdata_start = offset
        if rtype == TYPE_MX:
            preference = struct.unpack(">H", data[offset:offset + 2])[0]
            exchange, _ = read_name(data, offset + 2)
            answers.append({"preference": preference, "exchange": exchange})
        elif rtype == TYPE_TXT:
            text = b""
            pos = offset
            end = offset + rdlength
            while pos < end:
                size = data[pos]
                pos += 1
                text += data[pos:pos + size]
                pos += size
            answers.append(text.decode("utf-8", "replace"))
        offset = rdata_start + rdlength
    return answers


def doh_query(domain, qtype):
    """Fallback: DNS-over-HTTPS (works where raw UDP DNS is blocked)."""
    type_name = {TYPE_MX: "MX", TYPE_TXT: "TXT"}[qtype]
    url = "https://dns.google/resolve?" + urllib.parse.urlencode(
        {"name": domain, "type": type_name})
    request = urllib.request.Request(
        url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.load(response)
    if payload.get("Status") != 0:
        raise ValueError(f"DNS status {payload.get('Status')}")
    answers = []
    for answer in payload.get("Answer", []):
        if answer["type"] == TYPE_MX:
            preference, exchange = answer["data"].split(None, 1)
            answers.append({"preference": int(preference),
                            "exchange": exchange.rstrip(".")})
        elif answer["type"] == TYPE_TXT:
            answers.append(answer["data"].strip('"'))
    return answers


def query(domain, qtype):
    try:
        return dns_query(domain, qtype)
    except OSError:
        return doh_query(domain, qtype)


def check_domain(domain):
    domain = domain.strip().lower().rstrip(".")
    result = {"domain": domain, "mx": [], "spf": None,
              "can_receive_mail": False, "notes": []}
    try:
        result["mx"] = sorted(query(domain, TYPE_MX),
                               key=lambda r: r["preference"])
    except Exception as exc:  # noqa: BLE001 - report, don't crash
        result["notes"].append(f"MX lookup failed: {exc}")
    try:
        for txt in query(domain, TYPE_TXT):
            if txt.lower().startswith("v=spf1"):
                result["spf"] = txt
                break
    except Exception as exc:  # noqa: BLE001
        result["notes"].append(f"TXT lookup failed: {exc}")

    result["can_receive_mail"] = bool(result["mx"])
    if not result["mx"]:
        result["notes"].append(
            "No MX record: this domain cannot receive email yet. "
            "Add an MX record pointing to your mail provider.")
    if result["mx"] and not result["spf"]:
        result["notes"].append(
            "MX is set but no SPF record found: add a TXT record "
            "like 'v=spf1 include:<provider> -all' so sent mail "
            "does not land in spam.")
    return result


def print_result(result):
    print(f"\n{result['domain']}")
    print("-" * len(result["domain"]))
    if result["mx"]:
        print("MX records (mail servers):")
        for record in result["mx"]:
            print(f"  {record['preference']:>3}  {record['exchange']}")
    else:
        print("MX records: none")
    print(f"SPF record: {result['spf'] or 'none'}")
    status = "YES - can receive email" if result["can_receive_mail"] \
        else "NO - cannot receive email yet"
    print(f"Can receive email: {status}")
    for note in result["notes"]:
        print(f"  note: {note}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check if a domain can receive email (MX + SPF).")
    parser.add_argument("domains", nargs="+", help="domain(s) to check")
    parser.add_argument("--json", action="store_true",
                        help="output JSON instead of text")
    args = parser.parse_args(argv)

    results = [check_domain(d) for d in args.domains]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print_result(result)
    return 0 if all(r["can_receive_mail"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
