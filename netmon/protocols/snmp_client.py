"""Cliente SNMPv2c sobre UDP (puerto 161 por defecto).

Flujo: el gestor envía GetRequest/GetNextRequest con un request-id aleatorio;
el agente responde con Response (0xA2) que trae el MISMO request-id. Si no llega
respuesta antes del timeout se reintenta 'retries' veces; si sigue sin llegar,
el dispositivo se considera "no responde" (incidente DEVICE_DOWN).

Nota: SNMPv2c no responde nada si la comunidad es incorrecta, por eso una
comunidad equivocada también se manifiesta como timeout.
"""
import random
import socket
import time

from . import ber

# OIDs de MIB-II (RFC 1213) usados por la plataforma
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECTID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"
OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"
OID_IF_TABLE_ENTRY = "1.3.6.1.2.1.2.2.1"

IF_COLUMNS = {   # columna de ifEntry -> nombre
    1: "ifIndex", 2: "ifDescr", 3: "ifType", 5: "ifSpeed", 7: "ifAdminStatus",
    8: "ifOperStatus", 10: "ifInOctets", 14: "ifInErrors", 16: "ifOutOctets",
    20: "ifOutErrors",
}
SYSTEM_OIDS = {OID_SYS_DESCR: "sysDescr", OID_SYS_UPTIME: "sysUpTime",
               OID_SYS_NAME: "sysName", OID_SYS_LOCATION: "sysLocation",
               OID_SYS_CONTACT: "sysContact"}

ERROR_STATUS = {0: "noError", 1: "tooBig", 2: "noSuchName", 3: "badValue",
                4: "readOnly", 5: "genErr", 6: "noAccess", 7: "wrongType",
                16: "authorizationError", 17: "notWritable"}


class SNMPTimeout(Exception):
    pass


class SNMPError(Exception):
    pass


class SNMPClient:
    VERSION_2C = 1

    def __init__(self, timeout=1.5, retries=1, on_request=None):
        self.timeout = timeout
        self.retries = retries
        self.on_request = on_request     # callback para estadísticas (opcional)

    def _exchange(self, host, port, community, pdu_type, varbinds,
                  non_repeaters=0, max_repetitions=0):
        req_id = random.randint(1, 2 ** 31 - 1)
        if pdu_type == ber.PDU_GETBULK:
            msg = ber.build_message(self.VERSION_2C, community, pdu_type, req_id, varbinds,
                                    non_repeaters, max_repetitions)
        else:
            msg = ber.build_message(self.VERSION_2C, community, pdu_type, req_id, varbinds)
        # Un socket UDP por intercambio: es seguro usarlo desde varios hilos a la vez
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            for attempt in range(self.retries + 1):
                if self.on_request:
                    self.on_request()
                try:
                    sock.sendto(msg, (host, port))
                except OSError as exc:
                    raise SNMPError("no se pudo enviar a %s:%s (%s)" % (host, port, exc))
                deadline = time.monotonic() + self.timeout
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    try:
                        data, _addr = sock.recvfrom(65535)
                    except socket.timeout:
                        break
                    except ConnectionResetError:
                        # Windows: ICMP 'port unreachable' llega como WSAECONNRESET
                        break
                    except OSError as exc:
                        raise SNMPError("error de red: %s" % exc)
                    try:
                        resp = ber.parse_message(data)
                    except ber.BERError:
                        continue                         # datagrama basura: ignorar
                    if resp["request_id"] != req_id or resp["pdu_type"] != ber.PDU_RESPONSE:
                        continue                         # respuesta de otra solicitud
                    if resp["error_status"]:
                        raise SNMPError("agente respondió %s (índice %s)" % (
                            ERROR_STATUS.get(resp["error_status"], resp["error_status"]),
                            resp["error_index"]))
                    return resp
            raise SNMPTimeout("sin respuesta de %s:%s tras %d intento(s) de %.1fs"
                              % (host, port, self.retries + 1, self.timeout))
        finally:
            sock.close()

    def get(self, host, port, community, oids):
        vbs = [(o, ber.NULL, None) for o in oids]
        resp = self._exchange(host, port, community, ber.PDU_GET, vbs)
        return {oid: (tag, val) for oid, tag, val in resp["varbinds"]}

    def get_next(self, host, port, community, oid):
        resp = self._exchange(host, port, community, ber.PDU_GETNEXT, [(oid, ber.NULL, None)])
        return resp["varbinds"][0]

    def walk(self, host, port, community, base_oid, max_rows=500):
        """Recorre un subárbol con GetNextRequest sucesivos."""
        base = ber.oid_to_tuple(base_oid)
        cur = base_oid
        out = []
        for _ in range(max_rows):
            oid, tag, val = self.get_next(host, port, community, cur)
            t = ber.oid_to_tuple(oid)
            if tag == ber.END_OF_MIB_VIEW or t[:len(base)] != base:
                break
            out.append((oid, tag, val))
            cur = oid
        return out

    # ------------------------------------------------------- consulta completa
    def poll_device(self, host, port, community):
        """Consulta el grupo system + ifTable. Devuelve dict con sys, interfaces
        y tiempo de respuesta. Lanza SNMPTimeout/SNMPError si falla."""
        t0 = time.monotonic()
        sysv = self.get(host, port, community, list(SYSTEM_OIDS.keys()) + [OID_IF_NUMBER])
        rtt_ms = (time.monotonic() - t0) * 1000.0
        sysinfo = {}
        for oid, name in SYSTEM_OIDS.items():
            tag, val = sysv.get(oid, (ber.NULL, None))
            if tag not in (ber.NO_SUCH_OBJECT, ber.NO_SUCH_INSTANCE):
                sysinfo[name] = val
        if "sysUpTime" in sysinfo and sysinfo["sysUpTime"] is not None:
            sysinfo["sysUpTime_s"] = round(sysinfo["sysUpTime"] / 100.0, 1)  # centésimas
        ifn = sysv.get(OID_IF_NUMBER, (ber.NULL, None))[1]
        sysinfo["ifNumber"] = ifn

        rows = {}
        for oid, tag, val in self.walk(host, port, community, OID_IF_TABLE_ENTRY):
            parts = ber.oid_to_tuple(oid)
            col, idx = parts[-2], parts[-1]
            if col in IF_COLUMNS:
                rows.setdefault(idx, {"ifIndex": idx})[IF_COLUMNS[col]] = val
        interfaces = [rows[k] for k in sorted(rows)]
        return {"sys": sysinfo, "interfaces": interfaces, "response_ms": round(rtt_ms, 2),
                "total_ms": round((time.monotonic() - t0) * 1000.0, 2)}
