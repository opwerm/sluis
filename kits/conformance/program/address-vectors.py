"""Makes address-vectors.json: the address at key@ of a value of a program (ADR 0110; docs/concepts/keys.md, "Keys for other programs").

It is written from the text of the documentation and shares no code with the actor `programs`, so that a mistake in the one shows
in the other. Run it by hand and only to add a case: a changed hash makes every value that a program holds unreadable.

    python3 kits/conformance/program/address-vectors.py > kits/conformance/program/address-vectors.json
"""

import base64
import hashlib
import json

PREFIX = b"sluis-program-address-v1\0"


def address_id(scope, parts):
    text = PREFIX + len(parts).to_bytes(4, "big")
    for part in parts:
        octets = part.encode("utf-8")
        text += len(octets).to_bytes(4, "big") + octets
    digest = hashlib.sha384(text).digest()
    h = base64.b32encode(digest).decode("ascii").rstrip("=").lower()
    assert len(h) == 77
    return scope + "." + h


CASES = [
    ("one part", "photos.root", ["master"]),
    ("another part", "photos.root", ["master2"]),
    ("another key of the program", "photos.index", ["master"]),
    ("another program", "albums.root", ["master"]),
    ("two parts", "photos.index", ["album", "7"]),
    ("the same octets, split elsewhere", "photos.index", ["albu", "m7"]),
    ("the same octets in one part", "photos.index", ["album7"]),
    ("the parts in another order", "photos.index", ["7", "album"]),
    ("a part that holds a separator", "photos.index", ["album/7"]),
    ("a part that holds a zero octet", "photos.index", ["album\x007"]),
    ("text that is not ASCII, by its octets", "photos.index", ["Straße", "日本"]),
    ("sixteen parts", "photos.index", [str(i) for i in range(16)]),
    ("a part of 1024 octets", "photos.index", ["a" * 1024]),
    ("sixteen parts of 1024 octets", "photos.index", ["b" * 1024] * 16),
    ("the longest names", "p" * 32 + "." + "k" * 32, ["x"]),
]

print(
    json.dumps(
        {
            "comment": "Made by address-vectors.py. Never change a line: key@ binds the values of programs to these ids.",
            "prefix_hex": PREFIX.hex(),
            "vectors": [{"name": n, "scope": s, "address": a, "id": address_id(s, a)} for n, s, a in CASES],
        },
        indent=2,
        ensure_ascii=True,
    )
)
