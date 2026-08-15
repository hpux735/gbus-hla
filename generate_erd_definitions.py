#!/usr/bin/env python3
"""Generate erd_definitions.py from the GE Appliance ERD JSON definitions.

Usage:
    python3 generate_erd_definitions.py [input.json] [output.py]
"""

import json
import re
import sys

# Scale factors are indicated in field names ("Volts x 100", "DegreesFx10")
# and descriptions ("degrees F x 10", "in hundredths").
#
# "x" must be a standalone multiplier token (preceded by whitespace/"(") or
# attached to a temperature/unit suffix ("Fx10", "SecondsX10", "lbsx10"),
# and NOT part of a word like "Index"/"AUX"/"max" or a conversion fraction
# like "x 5/9".
STANDALONE = re.compile(r'(?<![A-Za-z0-9])[xX]\s*(\d+(?:\.\d+)?)(?!\s*/)')
ATTACHED = re.compile(
    r'(?<=[a-z°])[xX](\d+(?:\.\d+)?)(?!\s*/)|(?<=[FC])[xX](\d+(?:\.\d+)?)(?!\s*/)'
)

NUMERIC_TYPES = {'u8', 'u16', 'u32', 'i8', 'i16', 'i32'}


def convert_values(values):
    """Convert string enum keys to ints."""
    out = {}
    for k, v in values.items():
        try:
            out[int(k)] = v
        except ValueError:
            out[k] = v
    return out


def scale_from_text(text):
    for pat in (STANDALONE, ATTACHED):
        m = pat.search(text)
        if m:
            val = m.group(1) or m.group(2)
            try:
                scale = float(val)
                if scale > 1:
                    return scale
            except (ValueError, TypeError):
                pass
    if re.search(r'hundredth', text, re.IGNORECASE):
        return 100.0
    if re.search(r'thousandth', text, re.IGNORECASE):
        return 1000.0
    if re.search(r'tenth', text, re.IGNORECASE):
        return 10.0
    return None


def field_scale(field, description):
    ftype = field.get('type', '')
    if ftype not in NUMERIC_TYPES:
        return None
    name = field.get('name', '')
    scale = scale_from_text(name)
    if scale:
        return scale
    low = name.lower()
    if 'padding' in low or 'reserved' in low:
        return None
    return scale_from_text(description)


def field_to_py(field, description):
    d = {'n': field['name'], 't': field['type'],
         'o': field.get('offset', 0), 's': field.get('size', 1)}
    if field.get('type') == 'enum' and field.get('values'):
        d['v'] = convert_values(field['values'])
    if 'bits' in field:
        d['b'] = (field['bits']['offset'], field['bits']['size'])
    scale = field_scale(field, description)
    if scale is not None:
        d['sc'] = scale
    return d


def main():
    in_path = sys.argv[1] if len(sys.argv) > 1 else 'appliance_api_erd_definitions.json'
    out_path = sys.argv[2] if len(sys.argv) > 2 else 'erd_definitions.py'

    with open(in_path) as f:
        data = json.load(f)

    lines = [
        '# Auto-generated from GE Appliances public-appliance-api-documentation.',
        '# Regenerate with: python3 generate_erd_definitions.py',
        '#',
        '# Field dict keys: n=name, t=type, o=offset, s=size, v=enum values,',
        '#                  b=(bit_offset, bit_size), sc=scale divisor',
        '',
        'ERD_DEFS = {',
    ]

    for erd in data['erds']:
        erd_id = int(erd['id'], 16)
        name = erd['name'].replace("'", "\\'")
        description = erd.get('description', '')
        lines.append("    0x{:04X}: {{'name': '{}', 'data': [".format(erd_id, name))
        for field in erd.get('data', []):
            lines.append('        {},'.format(repr(field_to_py(field, description))))
        lines.append('    ]},')

    lines.append('}')
    lines.append('')
    lines.append('ERD_NAMES = {erd: d["name"] for erd, d in ERD_DEFS.items()}')
    lines.append('')

    with open(out_path, 'w') as f:
        f.write('\n'.join(lines))

    print('Wrote {} with {} ERD definitions'.format(out_path, len(data['erds'])))


if __name__ == '__main__':
    main()
