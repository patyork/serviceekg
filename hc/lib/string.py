from __future__ import annotations

import re
import uuid

uuid_match_regex = re.compile(
    "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)


def replace(template: str, ctx: dict[str, str]) -> str:
    """Replace placeholders with their values and return the result.

    Example:

    >>> replace("$NAME is down", {"$NAME": "foo"})
    foo is down

    This function explicitly ignores "variable variables".
    In this example, placeholder's value itself contains a placeholder:

    >>> replace("Hello $FOO", {"$FOO": "$BAR", "$BAR": "World"})
    Wrong: Hello World
    Correct: Hello $BAR

    >>> replace("Hello $$FOO", {"$FOO": "BAR", "$BAR": "World"})
    Wrong: Hello World
    Correct: Hello $BAR

    In other words, this function only replaces placeholders that appear
    in the original template. It ignores any placeholders that "emerge"
    during string substitutions. This is done mainly to avoid unexpected
    behavior when check names or tags contain dollar signs.

    """

    parts = template.split("$")

    result = [parts.pop(0)]
    for part in parts:
        part = "$" + part
        for placeholder, value in ctx.items():
            if part.startswith(placeholder):
                part = part.replace(placeholder, value, 1)
                break
        result.append(part)

    return "".join(result)


def is_valid_uuid_string(value: str) -> bool:
    return bool(uuid_match_regex.match(value))


def match_keywords(haystack: str, keywords: str) -> bool:
    for s in keywords.split(","):
        s = s.strip()
        if s and s in haystack:
            return True

    return False


# 6-byte printable ID, generate from a UUID4
def printable_id6():
    # 1. Generate a standard UUID
    u = uuid.uuid4()
    
    # 2. Convert the 128-bit integer to Base62
    num = u.int
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    
    arr = []
    while num:
        num, rem = divmod(num, len(alphabet))
        arr.append(alphabet[rem])
    
    pid6 = "".join(reversed(arr))[:6].rjust(6, alphabet[0])
    return pid6
