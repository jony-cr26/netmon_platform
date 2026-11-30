"""Formato de mensajes DNS (RFC 1035) — compartido por el cliente y el
servidor DNS de laboratorio.

Mensaje DNS:
  +---------------------+
  | Header (12 bytes)   |  ID, banderas (QR, Opcode, AA, TC, RD, RA, RCODE),
  |                     |  QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
  +---------------------+
  | Question            |  QNAME (etiquetas), QTYPE, QCLASS
  | Answer              |  RR: NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA
  | Authority           |  RR (p.ej. SOA en respuestas NXDOMAIN)
  | Additional          |  RR
  +---------------------+

Nombres: secuencia de etiquetas <longitud><bytes>, terminada en 0. Se admite
compresión: dos bits altos '11' => puntero de 14 bits a otra posición.
"""
import ipaddress
import struct

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_ANY = 255
CLASS_IN = 1

TYPE_BY_NAME = {"A": TYPE_A, "NS": TYPE_NS, "CNAME": TYPE_CNAME, "SOA": TYPE_SOA,
                "PTR": TYPE_PTR, "MX": TYPE_MX, "TXT": TYPE_TXT, "AAAA": TYPE_AAAA}
NAME_BY_TYPE = {v: k for k, v in TYPE_BY_NAME.items()}

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
               4: "NOTIMP", 5: "REFUSED"}


class DNSFormatError(ValueError):
    pass


# --------------------------------------------------------------------- nombres
def encode_name(name):
    name = name.strip().rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise DNSFormatError("etiqueta inválida: %r" % label)
        out.append(len(raw))
        out += raw
    out.append(0)
    if len(out) > 255:
        raise DNSFormatError("nombre demasiado largo")
    return bytes(out)


def decode_name(data, pos):
    labels, jumped, end_pos, hops = [], False, pos, 0
    while True:
        if pos >= len(data):
            raise DNSFormatError("nombre truncado")
        ln = data[pos]
        if ln & 0xC0 == 0xC0:                       # puntero de compresión
            if pos + 1 >= len(data):
                raise DNSFormatError("puntero truncado")
            ptr = ((ln & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end_pos = pos + 2
            pos, jumped = ptr, True
            hops += 1
            if hops > 30:
                raise DNSFormatError("bucle de compresión")
            continue
        if ln == 0:
            if not jumped:
                end_pos = pos + 1
            break
        pos += 1
        labels.append(data[pos:pos + ln].decode("ascii", "replace"))
        pos += ln
    return ".".join(labels), end_pos


# ------------------------------------------------------------------- mensajes
def build_query(qid, name, qtype, rd=True):
    flags = 0x0100 if rd else 0                     # RD = recursión deseada
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def _parse_rdata(data, rtype, off, rdlen):
    rd = data[off:off + rdlen]
    if rtype == TYPE_A and rdlen == 4:
        return str(ipaddress.IPv4Address(rd))
    if rtype == TYPE_AAAA and rdlen == 16:
        return str(ipaddress.IPv6Address(rd))
    if rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
        return decode_name(data, off)[0]
    if rtype == TYPE_MX:
        pref = struct.unpack("!H", rd[:2])[0]
        return {"preference": pref, "exchange": decode_name(data, off + 2)[0]}
    if rtype == TYPE_SOA:
        mname, p = decode_name(data, off)
        rname, p = decode_name(data, p)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", data[p:p + 20])
        return {"mname": mname, "rname": rname, "serial": serial, "refresh": refresh,
                "retry": retry, "expire": expire, "minimum": minimum}
    if rtype == TYPE_TXT:
        out, i = [], 0
        while i < len(rd):
            ln = rd[i]
            out.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace"))
            i += 1 + ln
        return "".join(out)
    return rd.hex()


def parse_message(data):
    if len(data) < 12:
        raise DNSFormatError("mensaje más corto que el encabezado")
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    msg = {
        "id": qid,
        "qr": bool(flags & 0x8000), "opcode": (flags >> 11) & 0xF,
        "aa": bool(flags & 0x0400), "tc": bool(flags & 0x0200),
        "rd": bool(flags & 0x0100), "ra": bool(flags & 0x0080),
        "rcode": flags & 0x000F,
        "counts": {"qd": qd, "an": an, "ns": ns, "ar": ar},
        "questions": [], "answers": [], "authority": [], "additional": [],
    }
    pos = 12
    for _ in range(qd):
        name, pos = decode_name(data, pos)
        qtype, qclass = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        msg["questions"].append({"name": name, "type": qtype, "class": qclass})
    for section, count in (("answers", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            name, pos = decode_name(data, pos)
            if pos + 10 > len(data):
                raise DNSFormatError("RR truncado")
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10
            value = _parse_rdata(data, rtype, pos, rdlen)
            pos += rdlen
            msg[section].append({"name": name, "type": rtype,
                                 "type_name": NAME_BY_TYPE.get(rtype, str(rtype)),
                                 "class": rclass, "ttl": ttl, "value": value})
    return msg


# --------------------------------------------- construcción de respuestas (servidor)
def encode_rr(name, rtype, ttl, value):
    if rtype == TYPE_A:
        rdata = ipaddress.IPv4Address(value).packed
    elif rtype == TYPE_AAAA:
        rdata = ipaddress.IPv6Address(value).packed
    elif rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
        rdata = encode_name(value)
    elif rtype == TYPE_MX:
        rdata = struct.pack("!H", int(value["preference"])) + encode_name(value["exchange"])
    elif rtype == TYPE_TXT:
        raw = value.encode("utf-8")
        rdata = b"".join(bytes([len(raw[i:i + 255])]) + raw[i:i + 255]
                         for i in range(0, len(raw), 255)) or b"\x00"
    elif rtype == TYPE_SOA:
        rdata = (encode_name(value["mname"]) + encode_name(value["rname"]) +
                 struct.pack("!IIIII", value["serial"], value["refresh"], value["retry"],
                             value["expire"], value["minimum"]))
    else:
        raise DNSFormatError("tipo no soportado para codificar: %s" % rtype)
    return encode_name(name) + struct.pack("!HHIH", rtype, CLASS_IN, ttl, len(rdata)) + rdata


def build_response(query_bytes, rcode, answers=(), authority=(), aa=True, ra=False):
    """answers/authority: listas de (name, type, ttl, value)."""
    qid, qflags = struct.unpack("!HH", query_bytes[:4])
    _, qend = decode_name(query_bytes, 12)
    question = query_bytes[12:qend + 4]
    flags = 0x8000 | (qflags & 0x7800) | (qflags & 0x0100) | (rcode & 0xF)
    if aa:
        flags |= 0x0400
    if ra:
        flags |= 0x0080
    header = struct.pack("!HHHHHH", qid, flags, 1, len(answers), len(authority), 0)
    body = b"".join(encode_rr(*rr) for rr in answers) + b"".join(encode_rr(*rr) for rr in authority)
    return header + question + body
