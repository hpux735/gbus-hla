from saleae.analyzers import HighLevelAnalyzer, AnalyzerFrame

from erd_definitions import ERD_NAMES


# CRC-16/CCITT: polynomial 0x1021, seed 0x1021
POLY = 0x1021


def _make_crc_table():
    t = []
    for i in range(256):
        crc = i << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ POLY) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
        t.append(crc)
    return t


CRC_TABLE = _make_crc_table()


def crc16_update(crc, byte):
    return ((crc << 8) ^ CRC_TABLE[((crc >> 8) ^ byte) & 0xFF]) & 0xFFFF


def crc16_block(data, seed=POLY):
    crc = seed
    for b in data:
        crc = crc16_update(crc, b)
    return crc


def crc16_check(data):
    return crc16_block(data) == 0


STX = 0xE2
ETX = 0xE3
ESC = 0xE0
ACK_BYTE = 0xE1


CMD_NAMES_GEA3 = {
    0xA0: 'Read Req',
    0xA1: 'Read Resp',
    0xA2: 'Write Req',
    0xA3: 'Write Resp',
    0xA4: 'Sub-All',
    0xA5: 'Sub-All Ack',
    0xA6: 'Publication',
    0xA7: 'Pub Ack',
    0xA8: 'Host Startup',
}

CMD_NAMES_GEA2 = {
    0xF0: 'Read',
    0xF1: 'Write',
}


def erd_name(erd_id):
    if erd_id in ERD_NAMES:
        return ERD_NAMES[erd_id]
    return None


class GbusHLA(HighLevelAnalyzer):
    result_types = {
        'frame': {
            'format': '{{data.cmd_name}} {{data.detail}}'
        },
        'ack': {
            'format': 'ACK'
        },
        'error': {
            'format': '{{data.reason}}'
        },
    }

    def __init__(self):
        self._buffer = []
        self._frame_start = None
        self._in_frame = False
        self._escaped = False

    def decode(self, frame: AnalyzerFrame):
        if frame.type != 'data':
            return None

        data = frame.data.get('data', b'')
        if frame.data.get('error', False):
            return None

        results = []
        for byte in data:
            result = self._process_byte(byte, frame.start_time, frame.end_time)
            if result is not None:
                if isinstance(result, list):
                    results.extend(result)
                elif isinstance(result, tuple):
                    results.extend(result)
                else:
                    results.append(result)

        return results if results else None

    def _process_byte(self, byte, start_time, end_time):
        if self._escaped:
            self._escaped = False
            if self._in_frame:
                self._buffer.append(byte)
            return None

        if byte == ESC:
            self._escaped = True
            return None

        if byte == STX:
            result = None
            if self._in_frame:
                result = AnalyzerFrame('error', self._frame_start, start_time, {
                    'reason': 'Unterminated frame (overlapping STX)'
                })
            self._in_frame = True
            self._buffer = []
            self._frame_start = start_time
            return result

        if self._in_frame:
            if byte == ETX:
                return self._emit_frame(end_time)
            self._buffer.append(byte)
        elif byte == ACK_BYTE:
            return AnalyzerFrame('ack', start_time, end_time, {})

        return None

    def _emit_frame(self, end_time):
        self._in_frame = False
        buf = bytes(self._buffer)

        if len(buf) < 5:
            return AnalyzerFrame('error', self._frame_start, end_time, {
                'reason': 'Frame too short ({})'.format(len(buf))
            })

        if not crc16_check(buf):
            return AnalyzerFrame('error', self._frame_start, end_time, {
                'reason': 'CRC mismatch'
            })

        dest = buf[0]
        wire_len = buf[1]
        src = buf[2]
        cmd = buf[3]

        payload = buf[4:len(buf) - 2]
        crc_bytes = buf[len(buf) - 2:]

        expected_len = len(buf) + 2
        if wire_len != expected_len:
            return AnalyzerFrame('error', self._frame_start, end_time, {
                'reason': 'Length mismatch (wire={}, expected={})'.format(
                    wire_len, expected_len)
            })

        if cmd in CMD_NAMES_GEA3:
            protocol = 'GEA3'
            cmd_name = CMD_NAMES_GEA3[cmd]
        elif cmd in CMD_NAMES_GEA2:
            protocol = 'GEA2'
            cmd_name = CMD_NAMES_GEA2[cmd]
        else:
            protocol = '?'
            cmd_name = '0x{:02X}'.format(cmd)

        detail = self._decode_payload(cmd, payload)

        return AnalyzerFrame('frame', self._frame_start, end_time, {
            'dest': '0x{:02X}'.format(dest),
            'src': '0x{:02X}'.format(src),
            'cmd': '0x{:02X}'.format(cmd),
            'cmd_name': cmd_name,
            'protocol': protocol,
            'length': wire_len,
            'payload': payload.hex(' ') if payload else '',
            'crc': '{:02X} {:02X}'.format(crc_bytes[0],
                                          crc_bytes[1]) if len(crc_bytes) == 2 else '',
            'detail': detail or '',
            'summary': '{} src={} dest={}'.format(cmd_name,
                                                  '0x{:02X}'.format(src),
                                                  '0x{:02X}'.format(dest)),
        })

    def _decode_payload(self, cmd, payload):
        def erd_str(erd):
            name = erd_name(erd)
            if name:
                return 'ERD=0x{:04X} ({})'.format(erd, name)
            return 'ERD=0x{:04X}'.format(erd)

        if cmd == 0xA0:
            if len(payload) >= 3:
                rid = payload[0]
                erd = (payload[1] << 8) | payload[2]
                return 'req_id=0x{:02X} {}'.format(rid, erd_str(erd))
        elif cmd == 0xA1:
            if len(payload) >= 4:
                rid = payload[0]
                erd = (payload[1] << 8) | payload[2]
                sz = payload[3]
                d = payload[4:] if len(payload) > 4 else b''
                return 'req_id=0x{:02X} {} size={} data={}'.format(
                    rid, erd_str(erd), sz, d.hex(' '))
        elif cmd == 0xA2:
            if len(payload) >= 4:
                rid = payload[0]
                erd = (payload[1] << 8) | payload[2]
                sz = payload[3]
                d = payload[4:] if len(payload) > 4 else b''
                return 'req_id=0x{:02X} {} size={} data={}'.format(
                    rid, erd_str(erd), sz, d.hex(' '))
        elif cmd == 0xA3:
            if len(payload) >= 1:
                rid = payload[0]
                return 'req_id=0x{:02X}'.format(rid)
        elif cmd == 0xA4:
            if len(payload) >= 2:
                rid = payload[0]
                st = payload[1]
                if st == 0x00:
                    tn = 'initial'
                elif st == 0x01:
                    tn = 'keep-alive'
                else:
                    tn = '0x{:02X}'.format(st)
                return 'req_id=0x{:02X} type={}'.format(rid, tn)
        elif cmd == 0xA5:
            if len(payload) >= 1:
                rid = payload[0]
                return 'req_id=0x{:02X}'.format(rid)
        elif cmd == 0xA6:
            if len(payload) >= 4:
                rid = payload[0]
                erd = (payload[1] << 8) | payload[2]
                sz = payload[3]
                d = payload[4:] if len(payload) > 4 else b''
                return 'req_id=0x{:02X} {} size={} data={}'.format(
                    rid, erd_str(erd), sz, d.hex(' '))
        elif cmd == 0xA7:
            if len(payload) >= 1:
                rid = payload[0]
                return 'req_id=0x{:02X}'.format(rid)
        elif cmd == 0xA8:
            if len(payload) >= 1:
                rid = payload[0]
                return 'req_id=0x{:02X}'.format(rid)
        elif cmd == 0xF0:
            if len(payload) >= 3:
                cnt = payload[0]
                erd = (payload[1] << 8) | payload[2]
                if len(payload) >= 4:
                    sz = payload[3]
                    d = payload[4:] if len(payload) > 4 else b''
                    return 'count={} {} size={} data={}'.format(
                        cnt, erd_str(erd), sz, d.hex(' '))
                return 'count={} {}'.format(cnt, erd_str(erd))
        elif cmd == 0xF1:
            if len(payload) >= 4:
                cnt = payload[0]
                erd = (payload[1] << 8) | payload[2]
                sz = payload[3]
                d = payload[4:] if len(payload) > 4 else b''
                return 'count={} {} size={} data={}'.format(
                    cnt, erd_str(erd), sz, d.hex(' '))

        if payload:
            return 'payload={}'.format(payload.hex(' '))
        return None
