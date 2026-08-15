#!/usr/bin/env python3
"""Generate erd_definitions.py from the GE Appliance ERD JSON definitions.

Usage:
    python3 generate_erd_definitions.py [input.json] [output.py]
"""

import json
import sys


def convert_values(values):
    """Convert string enum keys to ints."""
    out = {}
    for k, v in values.items():
        try:
            out[int(k)] = v
        except ValueError:
            out[k] = v
    return out


def field_to_py(field):
    d = {'n': field['name'], 't': field['type'],
         'o': field.get('offset', 0), 's': field.get('size', 1)}
    if field.get('type') == 'enum' and field.get('values'):
        d['v'] = convert_values(field['values'])
    if 'bits' in field:
        d['b'] = (field['bits']['offset'], field['bits']['size'])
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
        '# Field dict keys: n=name, t=type, o=offset, s=size, v=enum values, b=(bit_offset, bit_size)',
        '',
        'ERD_DEFS = {',
    ]

    for erd in data['erds']:
        erd_id = int(erd['id'], 16)
        name = erd['name'].replace("'", "\\'")
        lines.append("    0x{:04X}: {{'name': '{}', 'data': [".format(erd_id, name))
        for field in erd.get('data', []):
            lines.append('        {},'.format(repr(field_to_py(field))))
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
