"""Codificación BER (ASN.1 Basic Encoding Rules) para SNMPv1/v2c.

Cada valor se codifica como TLV:  Tipo (1 byte) | Longitud | Valor

Etiquetas usadas por SNMP:
  0x02 INTEGER          0x04 OCTET STRING    0x05 NULL
  0x06 OBJECT IDENTIFIER 0x30 SEQUENCE
  0x40 IpAddress        0x41 Counter32       0x42 Gauge32
  0x43 TimeTicks        0x44 Opaque          0x46 Counter64
  0x80 noSuchObject     0x81 noSuchInstance  0x82 endOfMibView
  PDUs: 0xA0 GetRequest 0xA1 GetNextRequest 0xA2 Response 0xA3 SetRequest
        0xA5 GetBulkRequest 0xA7 SNMPv2-Trap

Longitud: si < 128, un byte. Si no, 0x80|n seguido de n bytes (big-endian).
"""

INTEGER = 0x02
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
SEQUENCE = 0x30
IPADDRESS = 0x40
COUNTER32 = 0x41
GAUGE32 = 0x42
TIMETICKS = 0x43
OPAQUE = 0x44
COUNTER64 = 0x46
NO_SUCH_OBJECT = 0x80
NO_SUCH_INSTANCE = 0x81
END_OF_MIB_VIEW = 0x82

PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_SET = 0xA3
PDU_GETBULK = 0xA5

TYPE_NAMES = {INTEGER: "INTEGER", OCTET_STRING: "OCTET STRING", NULL: "NULL",
              OID: "OID", IPADDRESS: "IpAddress", COUNTER32: "Counter32",
              GAUGE32: "Gauge32", TIMETICKS: "TimeTicks", COUNTER64: "Counter64",
              OPAQUE: "Opaque", NO_SUCH_OBJECT: "noSuchObject",
              NO_SUCH_INSTANCE: "noSuchInstance", END_OF_MIB_VIEW: "endOfMibView"}


class BERError(ValueError):
    pass


def enc_length(n):
    if n < 0x80:
        return bytes([n])
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(out)]) + out


def tlv(tag, value):
    return bytes([tag]) + enc_length(len(value)) + value


def enc_int(v, tag=INTEGER):
    if tag == INTEGER:
        # Complemento a dos, mínimo número de bytes
        n = max(1, (v.bit_length() + 8) // 8)
        return tlv(tag, v.to_bytes(n, "big", signed=True))
    # Tipos sin signo (Counter32, Gauge32, TimeTicks, Counter64)
    n = max(1, (v.bit_length() + 7) // 8)
    raw = v.to_bytes(n, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(tag, raw)


def enc_octets(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return tlv(OCTET_STRING, b)


def enc_null():
    return b"\x05\x00"


def oid_to_tuple(oid):
    if isinstance(oid, (tuple, list)):
        return tuple(int(x) for x in oid)
    return tuple(int(x) for x in oid.strip(".").split("."))


def oid_to_str(oid):
    return ".".join(str(x) for x in oid)


def enc_oid(oid):
    parts = oid_to_tuple(oid)
    if len(parts) < 2:
        raise BERError("OID demasiado corto")
    body = bytearray([parts[0] * 40 + parts[1]])    # primeros dos arcos: 40*X+Y
    for p in parts[2:]:
        if p == 0:
            body.append(0)
            continue
        stack = []
        while p:
            stack.append(p & 0x7F)
            p >>= 7
        for i, b in enumerate(reversed(stack)):      # base 128, bit alto = "sigue"
            body.append(b | (0x80 if i < len(stack) - 1 else 0))
    return tlv(OID, bytes(body))


def enc_ip(ip):
    return tlv(IPADDRESS, bytes(int(x) for x in ip.split(".")))


def enc_sequence(*items, tag=SEQUENCE):
    return tlv(tag, b"".join(items))


def encode_value(vtype, value):
    if vtype == INTEGER:
        return enc_int(value)
    if vtype in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return enc_int(value, vtype)
    if vtype == OCTET_STRING:
        return enc_octets(value)
    if vtype == OID:
        return enc_oid(value)
    if vtype == IPADDRESS:
        return enc_ip(value)
    if vtype in (NULL, NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW):
        return bytes([vtype, 0])
    raise BERError("tipo no soportado: 0x%02x" % vtype)


# ------------------------------------------------------------------ decodificar
def dec_tlv(data, pos=0):
    """Devuelve (tag, valor_bytes, nueva_pos)."""
    if pos + 2 > len(data):
        raise BERError("TLV truncado")
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        nb = ln & 0x7F
        if nb == 0 or nb > 4 or pos + nb > len(data):
            raise BERError("longitud BER inválida")
        ln = int.from_bytes(data[pos:pos + nb], "big")
        pos += nb
    if pos + ln > len(data):
        raise BERError("valor truncado")
    return tag, data[pos:pos + ln], pos + ln


def dec_oid(raw):
    if not raw:
        raise BERError("OID vacío")
    first = raw[0]
    parts = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(val)
            val = 0
    return tuple(parts)


def decode_value(tag, raw):
    if tag == INTEGER:
        return int.from_bytes(raw, "big", signed=True) if raw else 0
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(raw, "big", signed=False) if raw else 0
    if tag == OCTET_STRING:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.hex(":")
    if tag == OID:
        return oid_to_str(dec_oid(raw))
    if tag == IPADDRESS:
        return ".".join(str(b) for b in raw)
    if tag in (NULL, NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW):
        return None
    return raw.hex()


def dec_sequence_items(raw):
    items, pos = [], 0
    while pos < len(raw):
        tag, val, pos = dec_tlv(raw, pos)
        items.append((tag, val))
    return items


# --------------------------------------------------------------- mensaje SNMP
def build_message(version, community, pdu_type, request_id, varbinds,
                  error_status=0, error_index=0):
    """Message ::= SEQUENCE { version INTEGER, community OCTET STRING, PDU }
    PDU ::= [tipo] { request-id, error-status, error-index, VarBindList }
    VarBind ::= SEQUENCE { name OID, value ANY }

    varbinds: lista de (oid, vtype, value). Para GET/GETNEXT: vtype=NULL."""
    vbl = b"".join(enc_sequence(enc_oid(o), encode_value(t, v)) for o, t, v in varbinds)
    pdu = enc_sequence(enc_int(request_id), enc_int(error_status), enc_int(error_index),
                       enc_sequence(vbl), tag=pdu_type)
    return enc_sequence(enc_int(version), enc_octets(community), pdu)


def parse_message(data):
    """Devuelve dict con version, community, pdu_type, request_id,
    error_status, error_index, varbinds=[(oid_str, tag, valor)]."""
    tag, body, _ = dec_tlv(data, 0)
    if tag != SEQUENCE:
        raise BERError("el mensaje no es SEQUENCE")
    items = dec_sequence_items(body)
    if len(items) != 3:
        raise BERError("mensaje SNMP mal formado")
    version = decode_value(*items[0])
    community = items[1][1].decode("latin-1")
    pdu_type, pdu_raw = items[2]
    p = dec_sequence_items(pdu_raw)
    if len(p) != 4:
        raise BERError("PDU mal formada")
    req_id = decode_value(*p[0])
    if pdu_type == PDU_GETBULK:
        err_status, err_index = decode_value(*p[1]), decode_value(*p[2])  # non-rep / max-rep
    else:
        err_status, err_index = decode_value(*p[1]), decode_value(*p[2])
    varbinds = []
    for vtag, vraw in dec_sequence_items(p[3][1]):
        if vtag != SEQUENCE:
            raise BERError("VarBind no es SEQUENCE")
        (otag, oraw), (valtag, valraw) = dec_sequence_items(vraw)
        varbinds.append((oid_to_str(dec_oid(oraw)), valtag, decode_value(valtag, valraw)))
    return {"version": version, "community": community, "pdu_type": pdu_type,
            "request_id": req_id, "error_status": err_status,
            "error_index": err_index, "varbinds": varbinds}
