from saleae.analyzers import HighLevelAnalyzer, AnalyzerFrame

try:
    from saleae.data import GraphTimeDelta
except ImportError:
    try:
        from saleae.data.timing import GraphTimeDelta
    except ImportError:
        GraphTimeDelta = None

from erd_definitions import ERD_DEFS, ERD_NAMES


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
    0xA0: 'Read Request',
    0xA1: 'Read Response',
    0xA2: 'Write Request',
    0xA3: 'Write Response',
    0xA4: 'Subscribe All',
    0xA5: 'Subscribe All Ack',
    0xA6: 'Publication',
    0xA7: 'Publication Ack',
    0xA8: 'Host Startup',
}

CMD_NAMES_GEA2 = {
    0xF0: 'Read',
    0xF1: 'Write',
}

READ_RESULTS = {0: 'success', 1: 'unsupported ERD', 2: 'busy'}
WRITE_RESULTS = {0: 'success', 1: 'unsupported ERD', 2: 'incorrect size', 3: 'busy'}
SUBSCRIBE_RESULTS = {0: 'success', 1: 'no available subscriptions'}


class GbusHLA(HighLevelAnalyzer):
    result_types = {
        'stx': {'format': 'Start {{data.value}}'},
        'dest': {'format': 'Dest {{data.value}}'},
        'len': {'format': 'Len {{data.value}}'},
        'src': {'format': 'Src {{data.value}}'},
        'cmd': {'format': '{{data.value}}'},
        'field': {'format': '{{data.value}}'},
        'erd': {'format': 'ERD {{data.value}}'},
        'data': {'format': 'Data {{data.value}}'},
        'crc': {'format': 'CRC {{data.value}}'},
        'etx': {'format': 'End {{data.value}}'},
        'ack': {'format': 'ACK'},
        'error': {'format': '{{data.reason}}'},
    }

    def __init__(self):
        self._bytes = []
        self._times = []
        self._stx_start = None
        self._stx_end = None
        self._esc_start = None
        self._in_frame = False
        self._escaped = False

    def decode(self, frame):
        if frame.type != 'data':
            return None

        data = frame.data.get('data', b'')
        if frame.data.get('error', False) or not data:
            return None

        results = []
        n = len(data)

        if n == 1:
            result = self._process_byte(data[0], frame.start_time, frame.end_time)
            if result is not None:
                results = list(result) if isinstance(result, (list, tuple)) else [result]
        else:
            duration = float(frame.end_time - frame.start_time)
            width = duration / n
            gap = width * 0.001
            for i, byte in enumerate(data):
                start_sec = width * i
                end_sec = duration if i == n - 1 else width * (i + 1) - gap
                if GraphTimeDelta is not None:
                    byte_start = frame.start_time + GraphTimeDelta(second=start_sec)
                    byte_end = frame.start_time + GraphTimeDelta(second=end_sec)
                else:
                    byte_start = frame.start_time
                    byte_end = frame.end_time
                result = self._process_byte(byte, byte_start, byte_end)
                if result is not None:
                    if isinstance(result, (list, tuple)):
                        results.extend(result)
                    else:
                        results.append(result)

        return results if results else None

    def _process_byte(self, byte, start_time, end_time):
        if self._escaped:
            self._escaped = False
            if self._in_frame:
                self._bytes.append(byte)
                self._times.append((self._esc_start, end_time))
            return None

        if byte == ESC:
            self._escaped = True
            self._esc_start = start_time
            return None

        if byte == STX:
            result = None
            if self._in_frame:
                result = AnalyzerFrame('error', self._stx_start, start_time, {
                    'reason': 'Unterminated frame'
                })
            self._in_frame = True
            self._bytes = []
            self._times = []
            self._stx_start = start_time
            self._stx_end = end_time
            return result

        if self._in_frame:
            if byte == ETX:
                return self._emit_frame(start_time, end_time)
            self._bytes.append(byte)
            self._times.append((start_time, end_time))
        elif byte == ACK_BYTE:
            return AnalyzerFrame('ack', start_time, end_time, {})

        return None

    def _emit_frame(self, etx_start, etx_end):
        self._in_frame = False
        buf = bytes(self._bytes)
        times = self._times

        if len(buf) < 5:
            return AnalyzerFrame('error', self._stx_start, etx_end, {
                'reason': 'Frame too short ({})'.format(len(buf))
            })

        if not crc16_check(buf):
            return AnalyzerFrame('error', self._stx_start, etx_end, {
                'reason': 'CRC mismatch'
            })

        dest = buf[0]
        wire_len = buf[1]
        src = buf[2]
        cmd = buf[3]
        payload = buf[4:len(buf) - 2]
        crc_hi = buf[len(buf) - 2]
        crc_lo = buf[len(buf) - 1]

        expected_len = len(buf) + 2
        if wire_len != expected_len:
            return AnalyzerFrame('error', self._stx_start, etx_end, {
                'reason': 'Length mismatch (wire={}, expected={})'.format(
                    wire_len, expected_len)
            })

        _, cmd_name = self._cmd_info(cmd)
        payload_times = times[4:len(buf) - 2]

        frames = []

        detail = self._payload_summary(cmd, payload)
        cmd_label = '0x{:02X} {}'.format(cmd, cmd_name)
        if detail:
            cmd_label += ' {}'.format(detail)

        print(cmd_label)

        frames.append(AnalyzerFrame('stx', self._stx_start, self._stx_end,
                                    {'value': '0xE2'}))
        frames.append(AnalyzerFrame('dest', times[0][0], times[0][1],
                                    {'value': '0x{:02X}'.format(dest)}))
        frames.append(AnalyzerFrame('len', times[1][0], times[1][1],
                                    {'value': str(wire_len)}))
        frames.append(AnalyzerFrame('src', times[2][0], times[2][1],
                                    {'value': '0x{:02X}'.format(src)}))
        frames.append(AnalyzerFrame('cmd', times[3][0], times[3][1],
                                    {'value': cmd_label}))

        frames.extend(self._emit_payload_frames(cmd, payload, payload_times))

        crc_start = times[len(buf) - 2][0]
        crc_end = times[len(buf) - 1][1]
        frames.append(AnalyzerFrame('crc', crc_start, crc_end,
                                    {'value': '{:02X}{:02X}'.format(crc_hi, crc_lo)}))

        frames.append(AnalyzerFrame('etx', etx_start, etx_end, {'value': '0xE3'}))

        return frames

    def _cmd_info(self, cmd):
        if cmd in CMD_NAMES_GEA3:
            return 'GEA3', CMD_NAMES_GEA3[cmd]
        if cmd in CMD_NAMES_GEA2:
            return 'GEA2', CMD_NAMES_GEA2[cmd]
        return '?', '0x{:02X}'.format(cmd)

    @staticmethod
    def _erd_value(erd):
        name = ERD_NAMES.get(erd)
        value = '0x{:04X}'.format(erd)
        if name:
            value += ' ({})'.format(name)
        return value

    def _sub(self, type, value, t):
        return AnalyzerFrame(type, t[0], t[1], {'value': value})

    def _sub_range(self, type, value, times, start, end):
        return AnalyzerFrame(type, times[start][0], times[end - 1][1],
                             {'value': value})

    def _sub_erd(self, erd_bytes, times, start):
        erd = (erd_bytes[0] << 8) | erd_bytes[1]
        return self._sub_range('erd', self._erd_value(erd), times, start, start + 2)

    def _sub_data(self, data_bytes, times, start, erd=None):
        size = data_bytes[0]
        data = data_bytes[1:]
        value = 'size={}'.format(size)
        decoded = self._decode_erd_value(erd, data) if erd is not None else None
        if decoded:
            value += ' {}'.format(decoded)
        elif data:
            value += ' data={}'.format(data.hex(' '))
        return self._sub_range('data', value, times, start, len(times))

    def _decode_erd_value(self, erd, data):
        if erd is None or erd not in ERD_DEFS:
            return None
        fields = ERD_DEFS[erd].get('data', [])
        if not fields:
            return None
        parts = []
        for f in fields:
            val = self._decode_field(f, data)
            if val:
                parts.append('{}={}'.format(f['n'], val))
        return ', '.join(parts) if parts else None

    def _decode_field(self, f, data):
        t = f['t']
        off = f['o']
        size = f['s']

        if t == 'string':
            chunk = data[off:]
            if not chunk:
                return None
            raw = chunk.split(b'\x00')[0]
            s = raw.decode('ascii', errors='replace')
            return '"{}"'.format(s) if s else None

        if off + size > len(data):
            return None

        chunk = data[off:off + size]

        if t == 'enum':
            if 'b' in f:
                bit_off, bit_size = f['b']
                ival = (int.from_bytes(chunk, 'big') >> bit_off) & ((1 << bit_size) - 1)
            else:
                ival = int.from_bytes(chunk, 'big')
            name = f.get('v', {}).get(ival)
            return name if name is not None else str(ival)

        if t in ('u8', 'u16', 'u32', 'i8', 'i16', 'i32'):
            signed = t.startswith('i')
            ival = int.from_bytes(chunk, 'big', signed=signed)
            scale = f.get('sc')
            if scale:
                return self._format_scaled(ival / scale, scale)
            return str(ival)

        if t == 'bool':
            if 'b' in f:
                bit_off, bit_size = f['b']
                ival = (int.from_bytes(chunk, 'big') >> bit_off) & ((1 << bit_size) - 1)
            else:
                ival = int.from_bytes(chunk, 'big')
            return 'true' if ival else 'false'

        if t == 'raw':
            return chunk.hex(' ')

        return chunk.hex(' ')

    @staticmethod
    def _format_scaled(value, scale):
        decimals = {10.0: 1, 100.0: 2, 1000.0: 3}.get(scale, 2)
        s = '{:.{}f}'.format(value, decimals)
        if '.' in s:
            s = s.rstrip('0')
            if s.endswith('.'):
                s += '0'
        return s

    def _emit_payload_frames(self, cmd, payload, times):
        frames = []
        p = payload
        n = len(p)

        if cmd == 0xA0:  # Read Request: [req_id][erd_h][erd_l]
            if n >= 3:
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub_erd(p[1:3], times, 1))
        elif cmd == 0xA1:  # Read Response: [req_id][result][erd_h][erd_l][size][data]
            if n >= 5:
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub('field', 'Result {}'.format(self._read_result(p[1])), times[1]))
                frames.append(self._sub_erd(p[2:4], times, 2))
                frames.append(self._sub_data(p[4:], times, 4, (p[2] << 8) | p[3]))
        elif cmd == 0xA2:  # Write Request: [req_id][erd_h][erd_l][size][data]
            if n >= 5:
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub_erd(p[1:3], times, 1))
                frames.append(self._sub_data(p[3:], times, 3, (p[1] << 8) | p[2]))
        elif cmd == 0xA3:  # Write Response: [req_id][result][erd_h][erd_l]
            if n >= 5:
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub('field', 'Result {}'.format(self._write_result(p[1])), times[1]))
                frames.append(self._sub_erd(p[2:4], times, 2))
        elif cmd == 0xA4:  # Subscribe All: [req_id][type]
            if n >= 2:
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub('field', self._subscribe_type(p[1]), times[1]))
        elif cmd == 0xA5:  # Subscribe All Ack: [req_id][result]
            if n >= 2:
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub('field', 'Result {}'.format(self._subscribe_result(p[1])), times[1]))
        elif cmd == 0xA6:  # Publication: [context][req_id][count][erd_h][erd_l][size][data]
            if n >= 6:
                frames.append(self._sub('field', 'Context 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[1]), times[1]))
                frames.append(self._sub('field', 'Count {}'.format(p[2]), times[2]))
                frames.append(self._sub_erd(p[3:5], times, 3))
                frames.append(self._sub_data(p[5:], times, 5, (p[3] << 8) | p[4]))
        elif cmd == 0xA7:  # Publication Ack: [context][req_id]
            if n >= 2:
                frames.append(self._sub('field', 'Context 0x{:02X}'.format(p[0]), times[0]))
                frames.append(self._sub('field', 'ReqID 0x{:02X}'.format(p[1]), times[1]))
        elif cmd == 0xA8:  # Host Startup: (no payload)
            pass
        elif cmd == 0xF0:  # GEA2 Read: [count][erd_h][erd_l][size?][data?]
            if n >= 3:
                frames.append(self._sub('field', 'Count {}'.format(p[0]), times[0]))
                frames.append(self._sub_erd(p[1:3], times, 1))
                if n >= 4:
                    frames.append(self._sub_data(p[3:], times, 3, (p[1] << 8) | p[2]))
        elif cmd == 0xF1:  # GEA2 Write: [count][erd_h][erd_l][size?][data?]
            if n >= 3:
                frames.append(self._sub('field', 'Count {}'.format(p[0]), times[0]))
                frames.append(self._sub_erd(p[1:3], times, 1))
                if n >= 4:
                    frames.append(self._sub_data(p[3:], times, 3, (p[1] << 8) | p[2]))
        else:
            if n:
                frames.append(self._sub_range('data', p.hex(' '), times, 0, n))

        return frames

    def _payload_summary(self, cmd, payload):
        p = payload
        n = len(p)
        erd = None
        data = None

        if cmd == 0xA0:
            if n >= 3:
                erd = (p[1] << 8) | p[2]
        elif cmd == 0xA1:
            if n >= 4:
                erd = (p[2] << 8) | p[3]
                if n >= 6:
                    data = p[5:]
        elif cmd == 0xA2:
            if n >= 3:
                erd = (p[1] << 8) | p[2]
                if n >= 5:
                    data = p[4:]
        elif cmd == 0xA3:
            if n >= 4:
                erd = (p[2] << 8) | p[3]
        elif cmd == 0xA6:
            if n >= 5:
                erd = (p[3] << 8) | p[4]
                if n >= 7:
                    data = p[6:]
        elif cmd in (0xF0, 0xF1):
            if n >= 3:
                erd = (p[1] << 8) | p[2]
                if n >= 5:
                    data = p[4:]

        if erd is None:
            return ''
        summary = 'ERD={}'.format(self._erd_value(erd))
        decoded = self._decode_erd_value(erd, data) if data else None
        if decoded:
            summary += ' {}'.format(decoded)
        return summary

    @staticmethod
    def _read_result(r):
        name = READ_RESULTS.get(r)
        return '0x{:02X} ({})'.format(r, name) if name else '0x{:02X}'.format(r)

    @staticmethod
    def _write_result(r):
        name = WRITE_RESULTS.get(r)
        return '0x{:02X} ({})'.format(r, name) if name else '0x{:02X}'.format(r)

    @staticmethod
    def _subscribe_result(r):
        name = SUBSCRIBE_RESULTS.get(r)
        return '0x{:02X} ({})'.format(r, name) if name else '0x{:02X}'.format(r)

    @staticmethod
    def _subscribe_type(t):
        if t == 0x00:
            return 'Type add subscription'
        if t == 0x01:
            return 'Type retain subscription'
        return 'Type 0x{:02X}'.format(t)
