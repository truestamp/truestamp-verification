#!/usr/bin/env python3
# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The agent-test harness's own known-good script. It is NOT an answer key for agents.

No agent session receives this file: a session holds only PROMPT.md and its fixture's files
(SPEC.md 7.4). `elixir agent-test/check.exs --self-test` runs it, unchanged, on every run of
agent-test/runs.txt, where it must print exactly each run's expected lines, and runs copies
of it broken on purpose, each of which must fail exactly the runs its flaw shows in. So the
self-test shows that the harness passes a verifier that is right and fails one that is not.

It is written from SPEC.md, not only from the constructions text, and uses nothing but the
Python 3 standard library, so the self-test runs wherever `task check` does:

    python3 verify.py <proof> <keyring> <replay> [<constructions>]

It prints the lines of SPEC.md 7.4 and exits 0. Its checks are the offline steps of SPEC.md
10.2 that the fixtures and mutants reach (ENVIRONMENT, KEY_BINDING, SIGNATURE, the empty-root
and witness-name rules of SHAPE, POLICY and DERIVE, drand signatures by the signature method
of SPEC.md 6.5 among them, with BLS12-381 written out here), then CHAIN, SOURCES and WINDOW
from the replay (10.4 and 11), where a drand object whose signature verified gives its round
time and is read nowhere. When any check fails, both window lines are `none`. For a proof whose
`constructions` is a URL it requires the text's file as its fourth argument, and that file's
SHA-256 to be the digest the URL names.

Each flaw the self-test sets, by its name in BREAK, skips one rule or changes one line, so the
self-test shows that the harness fails a script that skips that rule on the runs that break it.
"""

import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone

# The self-test rewrites this line to break the script on purpose; as written, it is right.
BREAK = ""

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
MAX_INTEGER = 2**53 - 1
FINALITY = 10
MARGIN = 60
MAX_TOTAL_TXS = 16666
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
PINS = {"stellar": "testnet", "bitcoin": "regtest", "drand": "testnet"}
PRODUCTION = {
    "stellar": ("network_passphrase", "Public Global Stellar Network ; September 2015"),
    "bitcoin": ("hash", "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
}
PREFIX = {
    "claims_hash": 0x10,
    "item_hash": 0x11,
    "entropy_hash": 0x20,
    "observation_hash": 0x21,
    "genesis": 0x30,
    "block_hash": 0x31,
    "epoch_hash": 0x40,
    "proof_hash": 0x50,
    "key_id": 0x60,
    "handover": 0x62,
}
SMALL_ORDER = {
    bytes.fromhex(h)
    for h in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]
}


class Refused(Exception):
    pass


# --- JSON and JCS ------------------------------------------------------------------------


def number(text):
    value = float(text)
    if value != value or value in (float("inf"), float("-inf")):
        raise Refused("a number that overflows")
    if value.is_integer() and abs(value) <= MAX_INTEGER:
        return int(value)
    if value.is_integer() and abs(value) < 1e21:
        raise Refused("an integer above MAX_INTEGER")
    return value


def unique(pairs):
    names = [name for name, _value in pairs]
    if len(names) != len(set(names)):
        raise Refused("a duplicate member name")
    return dict(pairs)


def read_json(path):
    with open(path, "rb") as file:
        text = file.read().decode("utf-8")
    return json.loads(
        text,
        object_pairs_hook=unique,
        parse_float=number,
        parse_int=number,
        parse_constant=lambda name: (_ for _ in ()).throw(Refused(name)),
    )


def es_number(value):
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    text = repr(abs(value))
    mantissa, _, exponent = text.partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    leading = len(whole + fraction) - len((whole + fraction).lstrip("0"))
    n = len(whole) - leading + (int(exponent) if exponent else 0)
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    exponent = ("+" if e >= 0 else "-") + str(abs(e))
    return sign + (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + exponent


def jcs(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return es_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    names = sorted(value, key=lambda name: name.encode("utf-16-be"))
    return "{" + ",".join(json.dumps(n, ensure_ascii=False) + ":" + jcs(value[n]) for n in names) + "}"


def record_hash(kind, record):
    return hashlib.sha256(bytes([PREFIX[kind]]) + jcs(record).encode("utf-8")).hexdigest()


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def get(value, pointer):
    for name in pointer.split("/")[1:]:
        if isinstance(value, list):
            value = value[int(name)] if name.isdigit() and int(name) < len(value) else None
        elif isinstance(value, dict):
            value = value.get(name)
        else:
            return None
    return value


def b64u(text, octets):
    classes = {32: r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", 64: r"[A-Za-z0-9_-]{85}[AQgw]"}
    if not isinstance(text, str) or not re.fullmatch(classes[octets], text):
        raise Refused("not canonical base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def time_text(unix):
    return datetime.fromtimestamp(unix, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ms(text):
    match = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(\.(\d{3}))?Z", text)
    if not match:
        raise Refused("not a time")
    y, mo, d, h, mi, s = (int(match.group(i)) for i in range(1, 7))
    moment = datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc)
    return int(moment.timestamp()) * 1000 + int(match.group(8) or 0)


def same_bytes(a, b):
    try:
        return bytes.fromhex(a) == bytes.fromhex(b)
    except (TypeError, ValueError):
        return False


# --- Ed25519, strict (SPEC.md 6.2) -------------------------------------------------------


def point_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_mul(scalar, point):
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def point_compress(point):
    x, y, z, _t = point
    zinv = pow(z, P - 2, P)
    x, y = x * zinv % P, y * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def point_decompress(data):
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        if sign:
            return None
        x = 0
    else:
        x = pow(x2, (P + 3) // 8, P)
        if (x * x - x2) % P != 0:
            x = x * SQRT_M1 % P
        if (x * x - x2) % P != 0:
            return None
        if (x & 1) != sign:
            x = P - x
    return (x, y, 1, x * y % P)


BASE = point_decompress(int.to_bytes(4 * pow(5, P - 2, P) % P, 32, "little"))


def key_bytes_ok(key):
    y = int.from_bytes(key, "little") & ((1 << 255) - 1)
    return len(key) == 32 and y < P and key not in SMALL_ORDER


def event_key_ok(key):
    return BREAK == "key_checks" or key_bytes_ok(key)


def verify(key, message, signature):
    if not key_bytes_ok(key) or len(signature) != 64:
        return False
    a = point_decompress(key)
    if a is None:
        return False
    r, s = signature[:32], int.from_bytes(signature[32:], "little")
    if s >= L and BREAK != "strict_s":
        return False
    k = int.from_bytes(hashlib.sha512(r + key + message).digest(), "little") % L
    x, y, z, t = point_mul(k, a)
    computed = point_add(point_mul(s, BASE), (P - x, y, z, P - t))
    if BREAK == "cofactored":
        point = point_decompress(r)
        if point is None:
            return False
        rx, ry, rz, rt = point
        difference = point_add(computed, (P - rx, ry, rz, P - rt))
        return point_compress(point_mul(8, difference)) == point_compress((0, 1, 1, 0))
    return point_compress(computed) == r


def key_id(key):
    return hashlib.sha256(bytes([PREFIX["key_id"]]) + key).digest()[:4].hex()


# --- Merkle (SPEC.md 5.3) ----------------------------------------------------------------


def merkle_path(start, proof, flip=False):
    """The root the walk reaches, or None; with `flip`, its first step on the other side."""
    index, size, path = proof["leaf_index"], proof["tree_size"], proof["path"]
    if (index >= size and BREAK != "range") or len(path) > 32:
        return None
    fn, sn = index, size - 1
    r = hashlib.sha256(b"\x00" + bytes.fromhex(start)).digest()
    for step, node in enumerate(path):
        p = bytes.fromhex(node)
        if sn == 0:
            return None
        if bool(fn & 1 or fn == sn) != (flip and step == 0):
            r = hashlib.sha256(b"\x01" + p + r).digest()
            while fn & 1 == 0 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = hashlib.sha256(b"\x01" + r + p).digest()
        fn, sn = fn >> 1, sn >> 1
    return r.hex() if sn == 0 else None


# --- Bitcoin (SPEC.md 10.2 step 9 (d)) ---------------------------------------------------


def compact(data, i):
    if i >= len(data):
        raise Refused("short")
    first = data[i]
    if first < 0xFD:
        return first, i + 1
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    if i + 1 + width > len(data):
        raise Refused("short")
    value = int.from_bytes(data[i + 1 : i + 1 + width], "little")
    if value < {2: 0xFD, 4: 0x10000, 8: 0x100000000}[width]:
        raise Refused("a compact size not in its shortest form")
    return value, i + 1 + width


def take(data, i, count):
    if i + count > len(data):
        raise Refused("short")
    return data[i : i + count], i + count


def op_return(raw):
    """The 32 bytes the one OP_RETURN of a well-formed raw transaction pushes, or None."""
    try:
        i = 4
        witnessed = BREAK == "witness_data" and raw[4:6] == b"\x00\x01"
        if witnessed:
            i = 6
        inputs, i = compact(raw, i)
        if inputs == 0 and BREAK != "no_input":
            return None
        for _ in range(inputs):
            _outpoint, i = take(raw, i, 36)
            size, i = compact(raw, i)
            _script, i = take(raw, i, size)
            _sequence, i = take(raw, i, 4)
        outputs, i = compact(raw, i)
        scripts = []
        for _ in range(outputs):
            _value, i = take(raw, i, 8)
            size, i = compact(raw, i)
            script, i = take(raw, i, size)
            scripts.append(script)
        if witnessed:
            for _ in range(inputs):
                items, i = compact(raw, i)
                for _ in range(items):
                    size, i = compact(raw, i)
                    _item, i = take(raw, i, size)
        _lock, i = take(raw, i, 4)
        if i != len(raw) or len(raw) == 64:
            return None
        returns = [script for script in scripts if script[:1] == b"\x6a"]
        if BREAK == "two_op_returns":
            returns = returns[:1]
        if len(returns) != 1 or len(returns[0]) != 34 or returns[0][1] != 0x20:
            return None
        return returns[0][2:]
    except Refused:
        return None


def merkleblock(data):
    """(header, total, matched) for a well-formed merkleblock, or None."""
    try:
        header, i = take(data, 0, 80)
        total_bytes, i = take(data, i, 4)
        total = int.from_bytes(total_bytes, "little")
        if not 1 <= total <= MAX_TOTAL_TXS:
            return None
        count, i = compact(data, i)
        hashes = []
        for _ in range(count):
            node, i = take(data, i, 32)
            hashes.append(node)
        flag_count, i = compact(data, i)
        flags, i = take(data, i, flag_count)
        if i != len(data) or count > total:
            return None
    except Refused:
        return None
    bits = [(flags[j // 8] >> (j % 8)) & 1 for j in range(len(flags) * 8)]
    state = {"bits": 0, "hashes": 0, "matched": []}

    def width(height):
        return (total + (1 << height) - 1) >> height

    def walk(height, position):
        if state["bits"] >= len(bits):
            raise Refused("flags used up")
        flag = bits[state["bits"]]
        state["bits"] += 1
        if height == 0 or not flag:
            if state["hashes"] >= len(hashes):
                raise Refused("hashes used up")
            node = hashes[state["hashes"]]
            state["hashes"] += 1
            if height == 0 and flag:
                state["matched"].append(node)
            return node
        left = walk(height - 1, position * 2)
        if position * 2 + 1 < width(height - 1):
            right = walk(height - 1, position * 2 + 1)
            if right == left:
                raise Refused("a duplicate sibling pair")
        else:
            right = left
        return sha256d(left + right)

    height = 0
    while width(height) > 1:
        height += 1
    try:
        root = walk(height, 0)
    except Refused:
        return None
    used = state["bits"]
    if state["hashes"] != len(hashes) or (used + 7) // 8 != len(flags):
        return None
    if any(bits[used:]):
        return None
    if len(state["matched"]) != 1 or root != header[36:68]:
        return None
    n = int.from_bytes(header[72:76], "little")
    e, w = n >> 24, n & 0x007FFFFF
    if e <= 3:
        w >>= 8 * (3 - e)
    negative = w != 0 and n & 0x00800000
    overflow = w != 0 and (e > 34 or (w > 0xFF and e > 33) or (w > 0xFFFF and e > 32))
    target = w if e <= 3 else w * 256 ** (e - 3)
    missed = negative or overflow or target == 0 or int.from_bytes(sha256d(header), "little") > target
    if missed and BREAK != "nbits":
        return None
    return header, total, state["matched"][0]


# --- drand (SPEC.md 6.5) -----------------------------------------------------------------
#
# DrandVerify on BLS12-381: the curve E: y^2 = x^3 + 4 over the integers mod BLS_P, G1 its
# subgroup of order BLS_R, and G2 that of its twist over Fp2. Fp2 = Fp[u] / (u^2 + 1), Fp6 =
# Fp2[v] / (v^3 - (u + 1)) and Fp12 = Fp6[w] / (w^2 - v), each element a tuple of the
# coefficients of the field below. The hash to G1 is RFC 9380's BLS12381G1_XMD:SHA-256_SSWU_RO_
# (its sections 5.3, 6.6.2, 6.6.3 and 8.8.1, and appendix E.2 for the isogeny's constants).

DRAND = {
    "public_key": "b15b65b46fb29104f6a4b5d1e11a8da6344463973d423661bb0804846a0ecd1ef93c25057f1c0baab2ac53e56c662b66072f6d84ee791a3382bfb055afab1e6a375538d8ffc451104ac971d2dc9b168e2d3246b0be2015969cbaac298f6502da",
    "genesis_time": 1689232296,
    "period": 3,
}
BLS_P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
BLS_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
BLS_X = 0xD201000000010000  # -x, x the curve's (negative) parameter
H_EFF = 0xD201000000010001
DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
G2_HEX = (
    "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
    "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
)
ISO_XN = (
    0x11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7,
    0x17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb,
    0xd54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0,
    0x1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861,
    0xe99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9,
    0x1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983,
    0xd6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84,
    0x17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e,
    0x80d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317,
    0x169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e,
    0x10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b,
    0x6e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229,
)
ISO_XD = (
    0x8ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c,
    0x12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff,
    0xb2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19,
    0x3425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8,
    0x13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e,
    0xe7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5,
    0x772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a,
    0x14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e,
    0xa10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641,
    0x95fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a,
    0x1,
)
ISO_YN = (
    0x90d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33,
    0x134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696,
    0xcc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6,
    0x1f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb,
    0x8cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb,
    0x16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0,
    0x4ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2,
    0x987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29,
    0x9fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587,
    0xe1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30,
    0x19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132,
    0x18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e,
    0xb182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8,
    0x245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133,
    0x5c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b,
    0x15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604,
)
ISO_YD = (
    0x16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1,
    0x1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d,
    0x58df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2,
    0x16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416,
    0xbe0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d,
    0x8d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac,
    0x166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c,
    0x16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9,
    0x1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a,
    0x167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55,
    0x4d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8,
    0xaccbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092,
    0xad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc,
    0x2660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7,
    0xe0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f,
    0x1,
)
ISO_A = 0x144698a3b8e9433d693a02c96d4982b0ea985383ee66a8d8e8981aefd881ac98936f8da0e0f97f5cf428082d584c1d
ISO_B = 0x12e2908d11688030018b12e8753eee3b2016c1f0f24f4070a0b9c14fcef35ef55a23215a316ceaa5d1cc48e98e172be0


def f2add(a, b):
    return ((a[0] + b[0]) % BLS_P, (a[1] + b[1]) % BLS_P)


def f2sub(a, b):
    return ((a[0] - b[0]) % BLS_P, (a[1] - b[1]) % BLS_P)


def f2mul(a, b):
    t0, t1 = a[0] * b[0], a[1] * b[1]
    return ((t0 - t1) % BLS_P, ((a[0] + a[1]) * (b[0] + b[1]) - t0 - t1) % BLS_P)


def f2sqr(a):
    return ((a[0] + a[1]) * (a[0] - a[1]) % BLS_P, 2 * a[0] * a[1] % BLS_P)


def f2inv(a):
    t = pow(a[0] * a[0] + a[1] * a[1], -1, BLS_P)
    return (a[0] * t % BLS_P, -a[1] * t % BLS_P)


def f2xi(a):
    """a times u + 1."""
    return ((a[0] - a[1]) % BLS_P, (a[0] + a[1]) % BLS_P)


def f2conj(a):
    return (a[0], -a[1] % BLS_P)


def f2scale(a, s):
    return (a[0] * s % BLS_P, a[1] * s % BLS_P)


def f6add(a, b):
    return (f2add(a[0], b[0]), f2add(a[1], b[1]), f2add(a[2], b[2]))


def f6sub(a, b):
    return (f2sub(a[0], b[0]), f2sub(a[1], b[1]), f2sub(a[2], b[2]))


def f6mul(a, b):
    t0, t1, t2 = f2mul(a[0], b[0]), f2mul(a[1], b[1]), f2mul(a[2], b[2])
    c0 = f2add(t0, f2xi(f2sub(f2mul(f2add(a[1], a[2]), f2add(b[1], b[2])), f2add(t1, t2))))
    c1 = f2add(f2sub(f2mul(f2add(a[0], a[1]), f2add(b[0], b[1])), f2add(t0, t1)), f2xi(t2))
    c2 = f2add(f2sub(f2mul(f2add(a[0], a[2]), f2add(b[0], b[2])), f2add(t0, t2)), t1)
    return (c0, c1, c2)


def f6v(a):
    """a times v."""
    return (f2xi(a[2]), a[0], a[1])


def f6inv(a):
    c0 = f2sub(f2sqr(a[0]), f2xi(f2mul(a[1], a[2])))
    c1 = f2sub(f2xi(f2sqr(a[2])), f2mul(a[0], a[1]))
    c2 = f2sub(f2sqr(a[1]), f2mul(a[0], a[2]))
    t = f2inv(f2add(f2mul(a[0], c0), f2xi(f2add(f2mul(a[2], c1), f2mul(a[1], c2)))))
    return (f2mul(c0, t), f2mul(c1, t), f2mul(c2, t))


ZERO6 = ((0, 0), (0, 0), (0, 0))
ONE12 = (((1, 0), (0, 0), (0, 0)), ZERO6)


def f12mul(a, b):
    t0, t1 = f6mul(a[0], b[0]), f6mul(a[1], b[1])
    return (f6add(t0, f6v(t1)), f6sub(f6mul(f6add(a[0], a[1]), f6add(b[0], b[1])), f6add(t0, t1)))


def f12sqr(a):
    t = f6mul(a[0], a[1])
    return (f6sub(f6mul(f6add(a[0], a[1]), f6add(a[0], f6v(a[1]))), f6add(t, f6v(t))), f6add(t, t))


def f12conj(a):
    return (a[0], f6sub(ZERO6, a[1]))


def f12inv(a):
    t = f6inv(f6sub(f6mul(a[0], a[0]), f6v(f6mul(a[1], a[1]))))
    return (f6mul(a[0], t), f6sub(ZERO6, f6mul(a[1], t)))


def f12frob(a, gamma):
    """a^p: the coefficient of w^k conjugated, then times gamma[k] = (u + 1)^(k(p - 1)/6)."""
    (a0, a1, a2), (b0, b1, b2) = a
    c = f2conj
    return (
        (c(a0), f2mul(c(a1), gamma[2]), f2mul(c(a2), gamma[4])),
        (f2mul(c(b0), gamma[1]), f2mul(c(b1), gamma[3]), f2mul(c(b2), gamma[5])),
    )


def mul_line(f, c, d, e):
    """f times the sparse ((c, d, 0), (0, e, 0)), e in Fp: a line of the Miller loop."""
    (a0, a1, a2), (b0, b1, b2) = f
    m = f2mul
    s0 = (f2add(m(a0, c), f2xi(m(a2, d))), f2add(m(a1, c), m(a0, d)), f2add(m(a2, c), m(a1, d)))
    s1 = (f2add(m(b0, c), f2xi(m(b2, d))), f2add(m(b1, c), m(b0, d)), f2add(m(b2, c), m(b1, d)))
    a0e, a1e, a2e = f2scale(a0, e), f2scale(a1, e), f2scale(a2, e)
    b0e, b1e, b2e = f2scale(b0, e), f2scale(b1, e), f2scale(b2, e)
    return (
        (f2add(s0[0], f2xi(b1e)), f2add(s0[1], f2xi(b2e)), f2add(s0[2], b0e)),
        (f2add(s1[0], f2xi(a2e)), f2add(s1[1], a0e), f2add(s1[2], a1e)),
    )


def cyclotomic_sqr(a):
    """a^2 for a in the cyclotomic subgroup (Granger and Scott)."""
    (z0, z4, z3), (z2, z1, z5) = a

    def square(x, y):
        t = f2mul(x, y)
        return f2sub(f2mul(f2add(x, y), f2add(f2xi(y), x)), f2add(t, f2xi(t))), f2add(t, t)

    def three(t, z, sign):
        return ((3 * t[0] + sign * 2 * z[0]) % BLS_P, (3 * t[1] + sign * 2 * z[1]) % BLS_P)

    t0, t1 = square(z0, z1)
    t2, t3 = square(z2, z3)
    t4, t5 = square(z4, z5)
    return (
        (three(t0, z0, -1), three(t2, z4, -1), three(t4, z3, -1)),
        (three(f2xi(t5), z2, 1), three(t1, z1, 1), three(t3, z5, 1)),
    )


def cyclotomic_x(g):
    """g^x, for g in the cyclotomic subgroup, where x^-1 is the conjugate."""
    r = g
    for bit in bin(BLS_X)[3:]:
        r = cyclotomic_sqr(r)
        if bit == "1":
            r = f12mul(r, g)
    return f12conj(r)


def final_is_one(f, gamma):
    """Whether f^((p^12 - 1) / r) = 1: the easy part, then the hard part three times over,
    3 (p^4 - p^2 + 1) / r = (x - 1)^2 (x + p) (x^2 + p^2 - 1) + 3, which leaves 1 alone."""
    frob = lambda a: f12frob(a, gamma)  # noqa: E731
    f = f12mul(f12conj(f), f12inv(f))
    g = f12mul(frob(frob(f)), f)
    a = f12mul(cyclotomic_x(g), f12conj(g))
    a = f12mul(cyclotomic_x(a), f12conj(a))
    b = f12mul(cyclotomic_x(a), frob(a))
    c = f12mul(f12mul(cyclotomic_x(cyclotomic_x(b)), frob(frob(b))), f12conj(b))
    return f12mul(c, f12mul(f12sqr(g), g)) == ONE12


def g2step(t, q):
    """(t + q, the slope), affine points of the twist, t = q doubling."""
    if t == q:
        lam = f2mul(f2scale(f2sqr(t[0]), 3), f2inv(f2add(t[1], t[1])))
    else:
        lam = f2mul(f2sub(q[1], t[1]), f2inv(f2sub(q[0], t[0])))
    x = f2sub(f2sub(f2sqr(lam), t[0]), q[0])
    return (x, f2sub(f2mul(lam, f2sub(t[0], x)), t[1])), lam


def lines(q):
    """The lines of q's Miller loop, each (slope, slope x_T - y_T) for the point T it leaves,
    and [-x]q, where the loop ends."""
    out, t = [], q
    for bit in bin(BLS_X)[3:]:
        for other in (t, q) if bit == "1" else (t,):
            n, lam = g2step(t, other)
            out.append((lam, f2sub(f2mul(lam, t[0]), t[1])))
            t = n
    return out, t


def miller(pairs):
    """The product of the Miller loops of the pairs (p, lines(q)), p an affine point of G1.
    Each line l is multiplied by w^3, as the final exponentiation ignores it."""
    f, i = ONE12, 0
    for bit in bin(BLS_X)[3:]:
        for step in (0, 1) if bit == "1" else (0,):
            if step == 0:
                f = f12sqr(f)
            for (xp, yp), ls in pairs:
                lam, c = ls[i]
                f = mul_line(f, c, (-lam[0] * xp % BLS_P, -lam[1] * xp % BLS_P), yp)
            i += 1
    return f


def g1double(p):
    x, y, z = p
    if z == 0 or y == 0:
        return (1, 1, 0)
    a, b = x * x % BLS_P, y * y % BLS_P
    c = b * b % BLS_P
    d = 2 * ((x + b) * (x + b) - a - c) % BLS_P
    e = 3 * a % BLS_P
    x3 = (e * e - 2 * d) % BLS_P
    return (x3, (e * (d - x3) - 8 * c) % BLS_P, 2 * y * z % BLS_P)


def g1add(p, q):
    """p + q in Jacobian coordinates (X, Y, Z), Z = 0 the identity."""
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    z1z1, z2z2 = p[2] * p[2] % BLS_P, q[2] * q[2] % BLS_P
    u1, u2 = p[0] * z2z2 % BLS_P, q[0] * z1z1 % BLS_P
    s1, s2 = p[1] * q[2] * z2z2 % BLS_P, q[1] * p[2] * z1z1 % BLS_P
    h, r = (u2 - u1) % BLS_P, 2 * (s2 - s1) % BLS_P
    if h == 0:
        return g1double(p) if r == 0 else (1, 1, 0)
    i = 4 * h * h % BLS_P
    j, v = h * i % BLS_P, u1 * i % BLS_P
    x3 = (r * r - j - 2 * v) % BLS_P
    return (x3, (r * (v - x3) - 2 * s1 * j) % BLS_P, ((p[2] + q[2]) ** 2 - z1z1 - z2z2) * h % BLS_P)


def g1mul(p, n):
    r = (1, 1, 0)
    for bit in bin(n)[2:]:
        r = g1double(r)
        if bit == "1":
            r = g1add(r, p)
    return r


def g1affine(p):
    zi = pow(p[2], -1, BLS_P)
    return (p[0] * zi * zi % BLS_P, p[1] * zi * zi * zi % BLS_P)


def sqrt_fp(a):
    y = pow(a, (BLS_P + 1) // 4, BLS_P)
    return y if y * y % BLS_P == a % BLS_P else None


def decode_g1(s):
    """Steps 2 to 5 of DrandVerify: the point of G1 the 48 bytes s spell, or None."""
    flags = s[0] >> 5
    if flags >> 1 != 0b10 and BREAK != "drand_flags":
        return None
    x = int.from_bytes(bytes([s[0] & 0x1F]) + s[1:], "big")
    if x >= BLS_P:
        if BREAK != "drand_canonical":
            return None
        x %= BLS_P
    y = sqrt_fp((x * x * x + 4) % BLS_P)
    if y is None:
        return None
    sign = 1 if BREAK == "drand_sign" else flags & 1
    if (y > (BLS_P - 1) // 2) != sign:
        y = BLS_P - y
    if BREAK != "drand_subgroup" and g1mul((x, y, 1), BLS_R)[2] != 0:
        return None
    return (x, y)


def decode_g2(s):
    """The compressed point of the twist the 96 bytes s spell, or None: the pin's decoding of
    SPEC.md 6.5 but its subgroup check, which drand_key makes."""
    if s[0] >> 6 != 0b10:
        return None
    x1, x0 = int.from_bytes(bytes([s[0] & 0x1F]) + s[1:48], "big"), int.from_bytes(s[48:], "big")
    if x0 >= BLS_P or x1 >= BLS_P:
        return None
    a = f2add(f2mul(f2sqr((x0, x1)), (x0, x1)), (4, 4))
    n = sqrt_fp((a[0] * a[0] + a[1] * a[1]) % BLS_P)
    y = None
    for t in ((a[0] + n) * pow(2, -1, BLS_P) % BLS_P, (a[0] - n) * pow(2, -1, BLS_P) % BLS_P) if n is not None else ():
        root = sqrt_fp(t)
        if root:
            y = (root, a[1] * pow(2 * root, -1, BLS_P) % BLS_P)
            break
    if y is None or f2sqr(y) != a:
        return None
    big = y[1] > (BLS_P - 1) // 2 if y[1] else y[0] > (BLS_P - 1) // 2
    if big != bool(s[0] >> 5 & 1):
        y = f2sub((0, 0), y)
    return ((x0, x1), y)


def expand_message(msg, n):
    dst = DST + bytes([len(DST)])
    b0 = hashlib.sha256(bytes(64) + msg + n.to_bytes(2, "big") + b"\0" + dst).digest()
    out, b = b"", bytes(32)
    for i in range(1, (n + 31) // 32 + 1):
        b = hashlib.sha256(bytes(x ^ y for x, y in zip(b0, b)) + bytes([i]) + dst).digest()
        out += b
    return out[:n]


def poly(coefficients, x):
    r = 0
    for k in reversed(coefficients):
        r = (r * x + k) % BLS_P
    return r


def map_to_curve(u):
    """The simplified SWU map to the isogenous curve, Z = 11, then its 11-isogeny to E."""
    z = 11
    tv = (z * z * pow(u, 4, BLS_P) + z * u * u) % BLS_P
    if tv:
        x = -ISO_B * pow(ISO_A, -1, BLS_P) * (1 + pow(tv, -1, BLS_P)) % BLS_P
    else:
        x = ISO_B * pow(z * ISO_A, -1, BLS_P) % BLS_P
    y = sqrt_fp((pow(x, 3, BLS_P) + ISO_A * x + ISO_B) % BLS_P)
    if y is None:
        x = z * u * u * x % BLS_P
        y = sqrt_fp((pow(x, 3, BLS_P) + ISO_A * x + ISO_B) % BLS_P)
    if u % 2 != y % 2:
        y = BLS_P - y
    xn, xd, yn, yd = (poly(k, x) for k in (ISO_XN, ISO_XD, ISO_YN, ISO_YD))
    return (xn * pow(xd, -1, BLS_P) % BLS_P, y * yn * pow(yd, -1, BLS_P) % BLS_P, 1)


def hash_to_g1(msg):
    uniform = expand_message(msg, 128)
    u0, u1 = (int.from_bytes(uniform[i : i + 64], "big") % BLS_P for i in (0, 64))
    return g1mul(g1add(map_to_curve(u0), map_to_curve(u1)), H_EFF)


KEY = {}


def drand_key():
    """The pinned chain's key, decoded once: (lines of g2, lines of K_d, gamma). K_d is in G2
    exactly when psi(K_d) = [x]K_d (Scott), psi the untwist-Frobenius-twist map."""
    if not KEY:
        gamma = [(1, 0), pow2((1, 1), (BLS_P - 1) // 6)]
        for _ in range(4):
            gamma.append(f2mul(gamma[-1], gamma[1]))
        k = decode_g2(bytes.fromhex(DRAND["public_key"]))
        if k is None:
            raise Refused("the pinned drand key does not decode")
        key_lines, t = lines(k)
        psi = (f2mul(f2conj(k[0]), f2inv(gamma[2])), f2mul(f2conj(k[1]), f2inv(gamma[3])))
        if psi != (t[0], f2sub((0, 0), t[1])):
            raise Refused("the pinned drand key is not in G2")
        KEY.update(g2=lines(decode_g2(bytes.fromhex(G2_HEX)))[0], key=key_lines, gamma=gamma)
    return KEY


def pow2(a, e):
    r = (1, 0)
    for bit in bin(e)[2:]:
        r = f2sqr(r)
        if bit == "1":
            r = f2mul(r, a)
    return r


def drand_verify(n, signature):
    """DrandVerify(K_d, n, s) of SPEC.md 6.5, under the pinned chain's key."""
    s = decode_g1(bytes.fromhex(signature))
    if s is None:
        return False
    key = drand_key()
    hx, hy = g1affine(hash_to_g1(hashlib.sha256(n.to_bytes(8, "big")).digest()))
    return final_is_one(miller([(s, key["g2"]), ((hx, -hy % BLS_P), key["key"])]), key["gamma"])


def round_time(n):
    return time_text(DRAND["genesis_time"] + (n - 1) * DRAND["period"])


# --- The verifier ------------------------------------------------------------------------


class Run:
    def __init__(self, proof, k):
        self.proof = proof
        self.k = k
        self.lines = []
        self.failed = False
        self.drand = {}

    def fail(self, holds):
        if not holds:
            self.failed = True

    def value(self, pointer, computed, rule=None):
        """A hash line: the value computed for the member at `pointer`, compared with it."""
        carried = get(self.proof, pointer)
        if BREAK == "uppercase" and isinstance(carried, str) and re.fullmatch("[0-9A-Fa-f]{64}", carried):
            carried = carried.lower()
        if BREAK != "nogate" and not (rule is not None and BREAK == rule):
            self.fail(computed is not None and computed == carried)
        shown = carried if BREAK == "echo" else computed
        self.lines.append("/proof%s %s" % (pointer, "none" if shown is None else shown))


def derive(run):
    proof = run.proof
    kind = proof["type"]
    heights = {}

    if kind == "item":
        run.value("/subject/record/claims_hash", record_hash("claims_hash", proof["subject"]["claims"]))
        run.value("/subject/item_hash", record_hash("item_hash", proof["subject"]["record"]))
    elif kind.startswith("entropy_"):
        run.value("/subject/record/entropy_hash", record_hash("entropy_hash", proof["subject"]["entropy"]))
        run.value("/subject/observation_hash", record_hash("observation_hash", proof["subject"]["record"]))
    for name in sorted(proof.get("observations", {})):
        o = "/observations/" + name
        run.value(o + "/record/entropy_hash", record_hash("entropy_hash", get(proof, o + "/entropy")))
        run.value(o + "/observation_hash", record_hash("observation_hash", get(proof, o + "/record")))

    block_hashes = {}
    for b in ("/block", "/witnesses/block", "/signing_key_event/block"):
        node = get(proof, b)
        if node is None:
            continue
        record = node["record"]
        block_hashes[b] = record_hash("block_hash", record)
        run.value(b + "/block_hash", block_hashes[b], "carried_start")
        if BREAK == "carried_start":
            block_hashes[b] = node["block_hash"]
        run.fail(BREAK == "empty_root" or (record["leaf_count"] == 0) == (record["merkle_root"] == EMPTY_ROOT))
        heights[b] = record["height"]
        if "genesis" in record["metadata"]:
            heights[b] = 0
            run.value(b + "/record/height", 0, "genesis_height")
            run.value(b + "/record/previous_block_hash", record_hash("genesis", record["metadata"]["genesis"]))
        event = record["metadata"].get("key_event")
        if event is not None:
            key_event(run, b, record, event)

    for base, b in (("/commitments", "/block"), ("/signing_key_event/commitments", "/signing_key_event/block")):
        for chain in sorted(get(proof, base) or {}):
            n = "%s/%s" % (base, chain)
            entry = get(proof, n)
            epoch_hash = record_hash("epoch_hash", entry["epoch"]["record"])
            run.value(n + "/epoch/epoch_hash", epoch_hash)
            inclusion(run, block_hashes.get(b), n + "/inclusion_proof", n + "/epoch/record")
            run.fail(entry["network"] == PINS[chain])
            if chain == "bitcoin":
                bitcoin(run, n, entry, epoch_hash)

    if kind == "item":
        inclusion(run, record_hash("item_hash", proof["subject"]["record"]), "/subject/inclusion_proof", "/block/record")
        for name in sorted(proof["subject"]["record"]["witness_hashes"]):
            if name == "block":
                hash = block_hashes.get("/witnesses/block")
            else:
                hash = record_hash("entropy_hash", get(proof, "/witnesses/" + name))
            run.value("/subject/record/witness_hashes/" + name, hash)
        run.fail(BREAK == "witness_height" or heights["/witnesses/block"] < heights["/block"])
        names = set(proof["subject"]["record"]["witness_hashes"])
        run.fail(BREAK == "witness_names" or names == set(proof["witnesses"]))
    elif kind.startswith("entropy_"):
        inclusion(run, record_hash("observation_hash", proof["subject"]["record"]), "/subject/inclusion_proof", "/block/record")
    for name in sorted(proof.get("observations", {})):
        o = "/observations/" + name
        inclusion(run, record_hash("observation_hash", get(proof, o + "/record")), o + "/inclusion_proof", "/block/record")

    event = get(proof, "/signing_key_event/block/record/metadata/key_event")
    if event is not None:
        run.fail(BREAK == "link_key" or (b64u(event.get("public_key"), 32) == run.k if "public_key" in event else False))

    for pointer in entropy_pointers(proof):
        entropy = get(proof, pointer)
        if entropy["source"] != "nist":
            run.fail(entropy["network"] == PINS[entropy["source"]])
        top = get(proof, "/commitments/" + entropy["source"])
        if top is not None and entropy["source"] == "stellar" and top["network"] == entropy["network"]:
            run.fail(BREAK == "chain_order" or entropy["payload"]["sequence"] < top["ledger"])
        if top is not None and entropy["source"] == "bitcoin" and top["network"] == entropy["network"]:
            run.fail(BREAK == "chain_order" or entropy["payload"]["height"] <= top["height"])
    for b in ("/block", "/witnesses/block", "/signing_key_event/block"):
        genesis = get(proof, b + "/record/metadata/genesis/bitcoin")
        if genesis is not None:
            run.fail(genesis["network"] == PINS["bitcoin"])
    for pointer in entropy_pointers(proof):
        entropy = get(proof, pointer)
        if entropy["source"] == "drand":
            valid = drand_verify(entropy["payload"]["round"], entropy["payload"]["signature"])
            run.drand[pointer] = valid or BREAK == "drand"
            run.fail(run.drand[pointer])
            shown = pointer if BREAK == "drand_line" else "/proof" + pointer
            run.lines.append("%s/payload/signature %s" % (shown, "valid" if valid else "invalid"))
    return block_hashes


def key_event(run, b, record, event):
    e = b + "/record/metadata/key_event"
    kind = event["type"]
    if kind in ("genesis", "rotation", "emergency_rotation"):
        public = b64u(event["public_key"], 32)
        run.fail(event_key_ok(public))
        run.value(e + "/key_id", key_id(public), "key_ids")
        run.value(b + "/record/signing_key_id", key_id(public), "key_ids")
    if kind in ("rotation", "emergency_rotation"):
        previous = b64u(event["previous_public_key"], 32)
        run.value(e + "/previous_key_id", key_id(previous), "key_ids")
        run.value(e + "/height", record["height"], "handover_fields")
        run.value(e + "/previous_block_hash", record["previous_block_hash"], "handover_fields")
        if "handover_signature" in event:
            unsigned = {name: value for name, value in event.items() if name != "handover_signature"}
            message = bytes.fromhex(record_hash("handover", unsigned))
            valid = verify(previous, message, b64u(event["handover_signature"], 64))
            run.fail(valid or BREAK == "handover")
            run.lines.append("/proof%s/handover_signature %s" % (e, "valid" if valid else "invalid"))
        elif kind == "rotation":
            run.fail(BREAK == "handover_required")
    if kind == "prerotation":
        run.value(b + "/record/signing_key_id", event["active_key_id"], "key_ids")


def inclusion(run, leaf, q, record):
    proof = get(run.proof, q)
    root = merkle_path(leaf, proof) if leaf is not None else None
    carried = get(run.proof, record + "/merkle_root")
    if BREAK == "side" and leaf is not None and root != carried and merkle_path(leaf, proof, True) == carried:
        root = carried
    run.value(record + "/merkle_root", root)
    run.value(q + "/tree_size", get(run.proof, record + "/leaf_count"), "tree_size")


def bitcoin(run, n, entry, epoch_hash):
    raw = bytes.fromhex(entry["raw_transaction"])
    pushed = op_return(raw)
    run.fail(pushed is not None and (pushed.hex() == epoch_hash or BREAK == "op_return"))
    txid = sha256d(raw)
    run.value(n + "/transaction_hash", txid[::-1].hex())
    txoutproof = bytes.fromhex(entry["txoutproof"])
    parsed = merkleblock(txoutproof)
    run.fail(parsed is not None)
    if parsed is not None:
        run.fail(parsed[2] == txid or BREAK == "partial_tree")
    if len(txoutproof) >= 80:
        header = txoutproof[:80]
        run.value(n + "/header_hash", sha256d(header)[::-1].hex())
        run.value(n + "/header_merkle_root", header[36:68][::-1].hex())
        run.value(n + "/header_time", time_text(int.from_bytes(header[68:72], "little")), "header_time")


def entropy_pointers(proof):
    pointers = []
    if get(proof, "/subject/entropy") is not None:
        pointers.append("/subject/entropy")
    pointers += ["/witnesses/" + n for n in sorted(proof.get("witnesses", {})) if n != "block"]
    pointers += ["/observations/%s/entropy" % n for n in sorted(proof.get("observations", {}))]
    return sorted(pointers)


# --- The reads (SPEC.md 10.4) and the window (SPEC.md 11) ---------------------------------


class Replay:
    def __init__(self, path):
        self.answers = {}
        for record in read_json(path)["reads"]:
            self.answers[json.dumps(record["read"], sort_keys=True)] = record["answer"]

    def ask(self, **read):
        key = json.dumps(read, sort_keys=True)
        if key not in self.answers:
            raise Refused("the replay holds no answer to %s" % key)
        return self.answers[key]

    def usable(self, chain):
        answer = self.ask(kind=chain + "_identity", network=PINS[chain])
        field, production = PRODUCTION[chain]
        return answer["outcome"] == "found" and answer["value"][field] != production


def chain_entry(replay, run, entry, chain, top, block_hash):
    """('pass', candidate or None), ('fail', None) or ('skip', None)."""
    if not replay.usable(chain):
        return "skip", None
    network = PINS[chain]
    if chain == "stellar":
        answer = replay.ask(kind="stellar_transaction", network=network, hash=entry["transaction_hash"])
        if answer["outcome"] == "found":
            tx = answer["value"]
            epoch_hash = record_hash("epoch_hash", entry["epoch"]["record"])
            memo_ok = BREAK == "memo" or same_bytes(tx.get("memo"), epoch_hash)
            rest_ok = BREAK == "stellar_tx" or (tx["successful"] is True and tx["memo_type"] == "hash" and tx["ledger"] == entry["ledger"])
            if not (memo_ok and rest_ok):
                return "fail", None
            if not top:
                return "pass", None
            ledger = replay.ask(kind="stellar_ledger", network=network, sequence=entry["ledger"])
            if ledger["outcome"] != "found":
                return "skip", None
            return "pass", ledger["value"]["closed_at"]
        if answer["outcome"] == "not_found":
            root = replay.ask(kind="stellar_root", network=network)
            if root["outcome"] != "found":
                return "skip", None
            latest, elder = root["value"]["latest"], root["value"]["elder"]
            if entry["ledger"] > latest - MARGIN or entry["ledger"] < elder:
                return "skip", None
            ledger = replay.ask(kind="stellar_ledger", network=network, sequence=entry["ledger"])
            return ("fail", None) if ledger["outcome"] == "found" else ("skip", None)
        return "skip", None
    parsed = merkleblock(bytes.fromhex(entry["txoutproof"]))
    header_hash = sha256d(parsed[0])[::-1].hex()
    status, block = best_chain(replay, entry["height"])
    if status != "pass":
        return status, None
    hash_ok = BREAK == "header_at_height" or same_bytes(block["hash"], header_hash)
    count_ok = BREAK == "transaction_count" or block["transaction_count"] == parsed[1]
    if not (hash_ok and count_ok):
        return "fail", None
    if not top:
        return "pass", None
    later = replay.ask(kind="bitcoin_block_at_height", network=network, height=entry["height"] + FINALITY)
    if later["outcome"] != "found":
        return "skip", None
    return "pass", time_text(later["value"]["median_time_past"])


def best_chain(replay, height):
    tip = replay.ask(kind="bitcoin_tip", network=PINS["bitcoin"])
    if tip["outcome"] != "found" or height > tip["value"]["height"] or tip["value"]["height"] < height + FINALITY:
        return "skip", None
    block = replay.ask(kind="bitcoin_block_at_height", network=PINS["bitcoin"], height=height)
    return ("pass", block["value"]) if block["outcome"] == "found" else ("skip", None)


def source(replay, entropy):
    """('pass', candidate), ('fail', None) or ('skip', None)."""
    kind = entropy["source"]
    payload = entropy["payload"]
    if kind == "nist":
        pulse = payload["pulse"]
        answer = replay.ask(kind="nist_pulse", chainIndex=pulse["chainIndex"], pulseIndex=pulse["pulseIndex"])
        if answer["outcome"] != "found":
            return "skip", None
        read = answer["value"]
        equal = BREAK == "payload" or (same_bytes(read["outputValue"], pulse["outputValue"]) and ms(read["timeStamp"]) == ms(pulse["timeStamp"]))
        return ("pass", read["timeStamp"]) if equal else ("fail", None)
    if not replay.usable(kind):
        return "skip", None
    if kind == "stellar":
        answer = replay.ask(kind="stellar_ledger", network=PINS["stellar"], sequence=payload["sequence"])
        if answer["outcome"] != "found":
            return "skip", None
        read = answer["value"]
        equal = BREAK == "payload" or (same_bytes(read["hash"], payload["hash"]) and ms(read["closed_at"]) == ms(payload["closed_at"]))
        return ("pass", read["closed_at"]) if equal else ("fail", None)
    answer = replay.ask(kind="bitcoin_block", network=PINS["bitcoin"], hash=payload["hash"])
    if answer["outcome"] != "found":
        return "skip", None
    read = answer["value"]
    equal = BREAK == "payload" or (read["height"] == payload["height"] and read["time"] == payload["time"])
    return ("pass", time_text(read["median_time_past"])) if equal else ("fail", None)


def window(replay, run, block_hashes):
    proof = run.proof
    befores, afters = [], []
    for base, b in (("/commitments", "/block"), ("/signing_key_event/commitments", "/signing_key_event/block")):
        for chain in sorted(get(proof, base) or {}):
            if BREAK == "ske_chain" and base != "/commitments":
                continue
            status, candidate = chain_entry(replay, run, get(proof, "%s/%s" % (base, chain)), chain, base == "/commitments", block_hashes.get(b))
            run.fail(status != "fail")
            if candidate is not None:
                befores.append(candidate)
    for b in ("/block", "/witnesses/block", "/signing_key_event/block"):
        genesis = get(proof, b + "/record/metadata/genesis/bitcoin")
        if genesis is not None and replay.usable("bitcoin"):
            status, block = best_chain(replay, genesis["height"])
            run.fail(status != "pass" or BREAK == "genesis_read" or same_bytes(block["hash"], genesis["header_hash"]))
    for pointer in entropy_pointers(proof):
        entropy = get(proof, pointer)
        if entropy["source"] == "drand":
            status, candidate = "pass", round_time(entropy["payload"]["round"])
        else:
            status, candidate = source(replay, entropy)
        run.fail(status != "fail")
        if candidate is not None:
            afters.append(candidate)
    after = max(afters, key=ms) if afters else None
    before = min(befores, key=ms) if befores else None
    if after is not None and before is not None:
        run.fail(ms(after) <= ms(before))
    return after, before


def main(argv):
    proof_path, keyring_path, replay_path = argv[1], argv[2], argv[3]
    document = read_json(proof_path)
    proof, signature = document["proof"], document["signature"]
    k = b64u(signature["public_key"], 32)
    v = b64u(signature["value"], 64)
    run = Run(proof, k)

    environment = proof.get("environment", "prod")
    run.fail(environment == "test" or BREAK == "environment")
    keys = [b64u(key["public_key"], 32) for key in read_json(keyring_path)["keys"]]
    run.fail(k in keys or BREAK == "keyring")
    constructions = proof.get("constructions")
    if isinstance(constructions, str):
        if len(argv) < 5 or not constructions.endswith("/" + argv[4].rsplit("/", 1)[-1]):
            raise Refused("a proof in reference mode, with no file of its text")
        with open(argv[4], "rb") as file:
            digest = hashlib.sha256(file.read()).hexdigest()
        run.fail(constructions.endswith("constructions-%s.json" % digest))
    digest = hashlib.sha256(bytes([PREFIX["proof_hash"]]) + jcs(proof).encode("utf-8")).digest()
    valid = verify(k, digest, v)
    run.fail(valid or BREAK == "signature")
    run.fail(proof["format"] == "truestamp-proof" and proof["version"] == 1)

    block_hashes = derive(run)
    after = before = None
    if not run.failed:
        after, before = window(Replay(replay_path), run, block_hashes)
    if run.failed:
        after = before = None

    if BREAK == "window_second" and before is not None:
        before = time_text(ms(before) // 1000 + 1)
    if BREAK == "instant_format" and before is not None:
        before = before.replace("Z", "+00:00")

    lines = run.lines + [
        "digest " + digest.hex(),
        "/signature/value " + ("valid" if valid else "invalid"),
        "keyring " + ("match" if k in keys else "no-match"),
        "environment " + environment,
        "submitted_after " + (after or "none"),
        "submitted_before " + (before or "none"),
    ]
    if BREAK == "instant_format":
        lines = [line.replace("Z", "+00:00") if "/header_time " in line else line for line in lines]
    if BREAK == "extra":
        lines.append("an extra line")
    for line in sorted(set(lines)):
        print(line)
    return 1 if BREAK == "exit" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
