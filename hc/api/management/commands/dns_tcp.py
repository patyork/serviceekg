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

# Logging
import requests as r
from django.conf import settings
POOML_API_KEY = settings.POOML_API_KEY
POOML_HEADERS = {'X-API-Key': POOML_API_KEY}
POOML_ENDPOINT = settings.POOML_ENDPOINT

def pooml_log(ip, handle_level, where):
    try:
        data = {"level":"info", "ip":ip, "handle_level":handle_level, "type":"DNS-TCP", "where": where}
        r.post(POOML_ENDPOINT, headers=POOML_HEADERS, json=data)
    except: pass


RE_UUID = re.compile(
    r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-4[a-fA-F0-9]{3}-[8|9|aA|bB][a-fA-F0-9]{3}-[a-fA-F0-9]{12}$"
)

RE_PING_KEY_SLUG = re.compile(r"^[a-zA-Z0-9_-]{22}\+[a-z0-9-_]+$")


a62 = set(string.ascii_letters + string.digits)
a62control = a62.union(set(['!', '$', '&', '%', '*']))

class LogSink(Protocol):
    def write(self, msg: str) -> None: ...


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
            return f"Check not found: {uuid}"
        except Check.MultipleObjectsReturned:
            return f"Ambiguous slug: {uuid}"

        try:
            pooml_log(src_ip, "valid", domain)
            check.ping(
                remote_addr=src_ip,
                scheme="DNS",
                method="DNS-TCP",
                ua=f"DNS-TCP from {src_ip}",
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


def encode_dns_name(domain_string):
    """
    Encodes a standard domain string (e.g., 'my-computer.local') into raw DNS wire format:
    [len][label][len][label][0]
    """
    encoded = b""
    for part in domain_string.split("."):
        if part: # Ignore empty parts from trailing dots
            encoded += len(part).to_bytes(1, byteorder='big') + part.encode('ascii')
    encoded += b"\x00"
    return encoded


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
    if qtype not in [1, 12]:
        return None, f"{domain_name} (dns_udp.py > Unsupported Type {qtype})"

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
    name_pointer = b'\xc0\x0c'  # Compression pointer to question domain at offset 12
    class_in = b'\x00\x01'       # Class: IN
    ttl = b'\x00\x00\x00\x3c'    # TTL: 60 seconds
    
    if qtype == 1:
        # --- Handle Type 1 (A Record) ---
        record_type = b'\x00\x01'        # Type: A
        rdata = b'\x7f\x00\x00\x01'     # 127.0.0.1 (4 bytes)
        data_len = len(rdata).to_bytes(2, byteorder='big')
        
    elif qtype == 12:
        # --- Handle Type 12 (PTR Record) ---
        record_type = b'\x00\x0c'        # Type: PTR (\x0c is 12 in hex)
        
        # Define the domain name you want this reverse lookup to point to
        target_hostname = "serviceekg.local" 
        rdata = encode_dns_name(target_hostname)
        data_len = len(rdata).to_bytes(2, byteorder='big')
    
    # Assemble the answer fields
    answer = name_pointer + record_type + class_in + ttl + data_len + rdata

    dns_payload = header + question + answer
    
    # 5. TCP Specific: Prepend the 2-byte payload length
    payload_length = len(dns_payload).to_bytes(2, byteorder='big')
    
    return payload_length + dns_payload, domain_name


class Command(BaseCommand):
    help = "Listen for DNS Record requests"

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument(
            "--ip", help="IP interface to listen on. Default: 0.0.0.0", default="0.0.0.0"
        )
        parser.add_argument(
            "--port", type=int, help="Port to listen on. Default: 5353", default=5353
        )

    def handle(self, ip: str, port: int, **options: Any) -> str:

        print("Listening for incoming DNS-TCP lookups...")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((ip, port))
            s.listen(5)
            print(f"DNS TCP listener active on {ip}:{port}...")
            
            while True:
                try:
                    client_sock, addr = s.accept()
                    from_ip, from_port = addr
                    
                    try:
                        # Step 1: Read the 2-byte length prefix to see how large the query payload is
                        len_bytes = client_sock.recv(2)
                        if not len_bytes or len(len_bytes) < 2:
                            return
                        
                        expected_len = int.from_bytes(len_bytes, byteorder='big')
                        
                        # Step 2: Read the actual DNS query body based on that length
                        dns_query_data = b""
                        while len(dns_query_data) < expected_len:
                            chunk = client_sock.recv(expected_len - len(dns_query_data))
                            if not chunk:
                                break
                            dns_query_data += chunk
                        
                        if len(dns_query_data) != expected_len:
                            return

                        # Step 3: Parse and build response
                        response, domain = build_dns_response(dns_query_data)

                        # Step 4: process check
                        domain_to_check(domain, from_ip)
                        
                        # Log the requested domain
                        print(f"[+TCP] Requested Domain: {domain} -> Resolved to 127.0.0.1 -> back to {from_ip}")
                        pooml_log(from_ip, "all", domain)
                        
                        if response:
                            client_sock.sendall(response)
                            
                    except Exception as e:
                        print(f"[-] Error parsing stream: {e}")
                    
                except KeyboardInterrupt:
                    print("\nShutting down DNS TCP listener.")
                    break
                except Exception as e:
                    print(f"[-] Connection error: {e}")

        return "DNS server stopped"
