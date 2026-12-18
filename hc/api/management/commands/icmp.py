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
from scapy.all import sniff, IP, ICMP, Raw
import string
import json
import time
from collections import deque

from hc.lib.logging import pooml_log

ICMP_DEBUG = True
if ICMP_DEBUG:
    LAST_TS = time.time()

RE_UUID = re.compile(
    r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-4[a-fA-F0-9]{3}-[8|9|aA|bB][a-fA-F0-9]{3}-[a-fA-F0-9]{12}$"
)

RE_PING_KEY_SLUG = re.compile(r"^[a-zA-Z0-9_-]{22}\+[a-z0-9-_]+$")


a62 = set(string.ascii_letters + string.digits)
a62control = a62.union(set(['!', '$', '&', '%', '*']))

class LogSink(Protocol):
    def write(self, msg: str) -> None: ...


# Cached check DB call
from functools import lru_cache
@lru_cache(maxsize=100)
def cache_check(code, _type="uuid"):
    try:
        if _type == 'uuid':
            check = Check.objects.get(code=code)
        elif _type == 'short_code':
            check = Check.objects.get(short_code=code)
        return check
    except Check.DoesNotExist:
        print(f"Check not found: {code}")
    except Check.MultipleObjectsReturned:
        print(f"Ambiguous slug: {code}")
    return None


# Expiring list of items
from collections import deque
import time

class ExpiringList:
    def __init__(self, ttl_seconds: float):
        self.ttl = ttl_seconds
        self.items = {}
        self._last_cleaned = time.monotonic()

    def clean(self):
        now = time.monotonic()
        expired = []

        # Python3.7+ dicts are in insertion order
        for key, ts in self.items.items():
            if now - ts > self.ttl:
                expired.append(key)
            else: break
        for key in expired: del self.items[key]
        self._last_cleaned = now

    def append(self, item):
        if time.monotonic() - 1 > self._last_cleaned: self.clean()
        self.items[item] = time.monotonic()

    def __contains__(self, item):
        if time.monotonic() - 1 > self._last_cleaned: self.clean()
        return item in self.items.keys()
recent_pings = ExpiringList(ttl_seconds=12)


def process_icmp_packet(packet):
    if ICMP_DEBUG: LAST_TS = time.time()
    # Check if the packet has an IP layer, ICMP layer, and a Raw payload
    if packet.haslayer(IP) and packet.haslayer(ICMP):
        # We look for type 8 (Echo Request) sent by our client
        if packet[ICMP].type == 8 and packet.haslayer(Raw):
            try:
                src_ip = packet[IP].src
                action = "success"
                method = "ICMP"
                valid_check = None

                payload = bytes(packet[ICMP].payload)
                payload_ascii = payload.decode('ascii', errors='ignore')
                payload_ascii = "".join(c for c in payload_ascii).strip()
                pooml_log(src_ip, "all", "ICMP", payload)

                
                if ('*' in payload_ascii): # Possible Full ICMP Payload - Can be more data
                    # *{uuid} or *{ping_key+slug}
                    payload_ascii = payload_ascii.split('*')[1]
                    #print("Full: ", payload_ascii)

                    code = payload_ascii.split('{')[1].split('}')[0]
                    if(RE_UUID.match(code)):  # UUID
                        if not code in recent_pings: # ICMP rate limiting (by check+type, not IP) # TODO: enable job-id in start/stop mode
                            recent_pings.append(code)
                            valid_check = cache_check(code)
                            if valid_check is None: return None
                            method = "ICMP-XL"
                elif ('+' in payload_ascii) and (any(control_char in payload_ascii for control_char in ['&', '!', '$', '%'])): # Basic 16-byte payload
                    # Extract only what we need
                    start = payload.find(b'+')
                    payload = payload[start+1:]
                    start = payload.find(b'+')
                    if start < 0: return None # Payload too short, must be at least 44 bytes to avoid missing data
                    payload = payload[:start]
                    print("Short Code:", len(payload), payload)

                    if 6 <= len(payload) <= 15: # Removed the start control character
                        b_action = payload[0]
                        short_code = payload[1:6].hex()
                        #b_type = payload[6]
                        #b_metric = payload[7:11]
                        #b_reserved = payload[11:]
                        if(b_action == b'&'): # Start
                            action = "start"
                        elif(b_action == b'!'): # Fail
                            action = "fail"
                        elif(b_action == b'$'): # Success
                            action = "success"
                        elif(b_action == b'%'): # Ignore
                            action = "ignore"

                        if not short_code in recent_pings: # ICMP rate limiting (by check+type, not IP)
                            recent_pings.append(short_code)
                            valid_check = cache_check(short_code, 'short_code')
                            if valid_check is None: return None

                if valid_check is not None:
                    try:
                        pooml_log(src_ip, "valid", "ICMP", payload)
                        valid_check.ping(
                            remote_addr=src_ip,
                            scheme="ICMP",
                            method=method,
                            ua=f"ICMP from {src_ip}",
                            body=b'',
                            action=action,
                            rid=None,
                        )
                    except Exception as ex:
                        print(ex)

                if ICMP_DEBUG:
                    print(f"[*] Received payload from {src_ip}: {payload} {time.time()-LAST_TS:.6f}")
                else: print(f"[*] Received payload from {src_ip}: {payload}")
            except Exception as e:
                print(f"[-] Failed to parse payload: {e}")


class Command(BaseCommand):
    help = "Listen for ICMP ping with custom payload"

    def add_arguments(self, parser: ArgumentParser) -> None:
        parser.add_argument(
            "--interface", help="Interface to listen on. Default: eth0", default="eth0"
        )

    def handle(self, interface: str, **options: Any) -> str:

        print("Listening for incoming ICMP packets with payloads...")
        # Sniff indefinitely; filter strictly for 'icmp' traffic
        sniff(filter="icmp", prn=process_icmp_packet, store=False)

        return "scapy sniff stopped"
