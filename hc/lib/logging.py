# Logging
import requests as r
from django.conf import settings
POOML_API_KEY = settings.POOML_API_KEY
POOML_HEADERS = {'X-API-Key': POOML_API_KEY}
POOML_ENDPOINT = settings.POOML_ENDPOINT

def pooml_log(ip, handle_level, _type, where):
    try:
        data = {"level":"info", "ip":ip, "handle_level":handle_level, "type":_type, "where": str(where)}
        r.post(POOML_ENDPOINT, headers=POOML_HEADERS, json=data, timeout=0.5)
    except: pass
