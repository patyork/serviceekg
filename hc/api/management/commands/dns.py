from __future__ import annotations

import re
import signal
from argparse import ArgumentParser
from types import FrameType
from typing import Any, Protocol

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import close_old_connections, connection

from hc.api.models import Check
from hc.lib.string import match_keywords

import socket


from scapy.all import sniff, IP, ICMP, Raw
import string
import json

RE_UUID = re.compile(
    r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-4[a-fA-F0-9]{3}-[8|9|aA|bB][a-fA-F0-9]{3}-[a-fA-F0-9]{12}$"
)

RE_PING_KEY_SLUG = re.compile(r"^[a-zA-Z0-9_-]{22}\+[a-z0-9-_]+$")


a62 = set(string.ascii_letters + string.digits)
a62control = a62.union(set(['!', '$', '&', '%', '*']))

class LogSink(Protocol):
    def write(self, msg: str) -> None: ...


def process_icmp_packet(packet):
    # Check if the packet has an IP layer, ICMP layer, and a Raw payload
    if packet.haslayer(IP) and packet.haslayer(ICMP):
        # We look for type 8 (Echo Request) sent by our client
        if packet[ICMP].type == 8 and packet.haslayer(Raw):
            try:
                src_ip = packet[IP].src

                # Extract and decode the raw data bytes
                payload = packet[Raw].load.decode('ascii', errors='ignore')  #TODO: Error drop if no slug, else continue
                #payload = "".join(c for c in payload if c in a62control).strip()
                payload = "".join(c for c in payload).strip()

                short_ping = True
                if('*' in payload):
                    # *{uuid} or *{ping_key+slug}
                    payload = payload.split('*')[1]
                    short_ping = False
                    print(payload)
                # Start -> 
                elif('&' in payload): 
                    payload = payload.split('&')[1]
                    print(payload)
                # Fail -> 
                elif('!' in payload): 
                    payload = payload.split('!')[1]
                    print(payload)
                    pass # fail
                elif('$' in payload): 
                    payload = payload.split('$')[1]
                    print(payload)
                    pass # success
                elif('%' in payload): 
                    payload = payload.split('%')[1]
                    print(payload)
                    pass # ignore

                if short_ping:
                    pass
                else:
                    code = payload.split('{')[1].split('}')[0]
                    if(RE_UUID.match(code)):  # UUID
                        action = "success"

                        try:
                            check = Check.objects.get(code=code)
                        except Check.DoesNotExist:
                            return f"Check not found: {code}"
                        except Check.MultipleObjectsReturned:
                            return f"Ambiguous slug: {code}"

                        try:
                            check.ping(
                                remote_addr=src_ip,
                                scheme="ICMP",
                                method="Long Payload",
                                ua=f"ICMP from {src_ip}",
                                body=b'',
                                action=action,
                                rid=None,
                            )
                        except Exception as ex:
                            print(ex)

                #for byte in payload.split(['!', '$', '&', '%'])[0]: print(byte)
                
                print(f"[*] Received payload from {src_ip}: {payload}")
            except Exception as e:
                print(f"[-] Failed to parse payload: {e}")


def domain_to_check(domain: str, src_ip: str):
    uuid = None
    key = slug = None
    action = "success"
    valid_main_domain = True # TODO: verify TLD; not a DNS Authority, drop bad requests

    # Assume that at this point the domain is valid
    for subdomain in domain.split('.'):
        if RE_UUID.match(subdomain):  # UUID
            uuid = subdomain
            print(f"Found a uuid: {subdomain}")
        elif 'status-' in subdomain.lower():
            action = subdomain.lower().split('status-')[1] # TODO: check against valid actions/statuses
            print(f"Found a status: {action}")
        else:
            print(f"Unknown data provided: {subdomain}") # TODO: check standard TLDs and ignore


    if uuid:
        try:
            check = Check.objects.get(code=uuid)
        except Check.DoesNotExist:
            return f"Check not found: {code}"
        except Check.MultipleObjectsReturned:
            return f"Ambiguous slug: {code}"

        try:
            check.ping(
                remote_addr=src_ip,
                scheme="DNS",
                method="A Record",
                ua=f"DNS Lookup from {src_ip}",
                body=b'',
                action=action,
                rid=None,
            )
        except Exception as ex:
            print(ex)
    elif key and slug:
        pass


def extract_domain(data):
    """
    Parses the DNS Question Section to extract the human-readable domain name string.
    DNS encodes domains as a sequence of labels: [length][string][length][string][0].
    """
    domain_parts = []
    # The DNS Question section starts right after the 12-byte DNS Header
    offset = 12 
    
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        offset += 1
        domain_parts.append(data[offset:offset+length].decode('ascii', errors='ignore'))
        offset += length
        
    domain_name = ".".join(domain_parts)
    # Extract query type (2 bytes right after the domain name string)
    qtype = int.from_bytes(data[offset:offset+2], byteorder='big')
    
    return domain_name, qtype, offset + 4  # Returns name, type, and end of question section

def build_dns_response(data):
    """
    Generates a raw binary DNS response mapping any requested A record to 127.0.0.1.
    """
    # 1. Parse incoming query details
    try:
        domain_name, qtype, question_end_offset = extract_domain(data)
    except Exception:
        return None, "Unknown/Malformed"

    # Only answer standard A queries (Type 1)
    if qtype != 1:
        return None, f"{domain_name} (Unsupported Type {qtype})"

    # 2. Build DNS Header (12 bytes)
    transaction_id = data[0:2]
    flags = b'\x81\x80'       # Standard response, No error
    qd_count = b'\x00\x01'    # 1 Question
    an_count = b'\x00\x01'    # 1 Answer
    ns_count = b'\x00\x00'    # 0 Authority records
    ar_count = b'\x00\x00'    # 0 Additional records
    
    header = transaction_id + flags + qd_count + an_count + ns_count + ar_count

    # 3. Echo back the exact Question Section
    question = data[12:question_end_offset]

    # 4. Build the Answer Section
    # Point back to the domain name string via a compression pointer to offset 12 (0xc00c)
    name_pointer = b'\xc0\x0c'
    type_a = b'\x00\x01'       # Type: A
    class_in = b'\x00\x01'     # Class: IN
    ttl = b'\x00\x00\x00\x3c'  # TTL: 60 seconds
    data_len = b'\x00\x04'     # IP length (4 bytes)
    ip_address = b'\x7f\x00\x00\x01' # 127.0.0.1
    
    answer = name_pointer + type_a + class_in + ttl + data_len + ip_address

    return header + question + answer, domain_name


class Command(BaseCommand):
    help = "Listen for DNS Record requests"

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument(
            "--ip", help="IP interface to listen on. Default: 0.0.0.0", default="0.0.0.0"
        )
        parser.add_argument(
            "--port", help="Port to listen on. Default: 5353", default=5353
        )

    def handle(self, ip: str, port: int, **options: Any) -> str:

        print("Listening for incoming DNS lookups...")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((ip, port))
            print(f"DNS listener active on {ip}:{port}...")
            
            while True:
                try:
                    # DNS query packets are typically small (under 512 bytes over UDP)
                    data, addr = s.recvfrom(512)
                    from_ip, from_port = addr
                    print(f"\n[+] Received {len(data)} bytes from {addr}")
                    
                    # Raw binary payload representing the DNS Header and Question
                    print(f"Raw Hex Payload: {data.hex()}")
                    
                    # Build the response and extract the domain name string
                    response, domain = build_dns_response(data)
                    
                    # Log the requested domain
                    print(f"[+] Requested Domain: {domain} -> Resolved to 127.0.0.1 -> back to {from_ip}")

                    # Process
                    domain_to_check(domain, from_ip)
                    
                    if response:
                        s.sendto(response, addr)
                    
                except KeyboardInterrupt:
                    print("\nShutting down DNS listener.")
                    break
                except Exception as e:
                    print(f"Error handling packet: {e}")

        return "DNS server stopped"
