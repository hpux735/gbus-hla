# GE Appliances GBus Protocol Analyzer

Saleae Logic 2 High-Level Analyzer (HLA) for the GE Appliances GEA2/GEA3 serial bus protocol.

Decodes frames from the Async Serial analyzer and displays parsed message fields. Each frame is broken down into sub-frames for every component (start byte, destination, length, source, command, ERD, data, checksum, end byte) so they appear individually on the timeline.

## Supported Protocols

- **GEA3** (newer appliances): full-duplex, 230400 baud, 8N1
- **GEA2** (older appliances): half-duplex, 19200 baud, 8N1

## Usage

1. Configure the **Async Serial** analyzer in Logic 2 with the correct baud rate for your appliance (230400 for GEA3, 19200 for GEA2).
2. Add this HLA, selecting the Async Serial analyzer as its input.
3. Captured frames are decoded and displayed with source/destination addresses, command types, and ERD references.

## Decoded Commands

| Command | Protocol | Description |
|---------|----------|-------------|
| Read Request | GEA3 0xA0 | Query an ERD value |
| Read Response | GEA3 0xA1 | Returns ERD data |
| Write Request | GEA3 0xA2 | Set an ERD value |
| Write Response | GEA3 0xA3 | Confirms write |
| Subscribe All | GEA3 0xA4 | Subscribe to all ERDs |
| Subscribe All Ack | GEA3 0xA5 | Subscription acknowledged |
| Publication | GEA3 0xA6 | ERD change broadcast |
| Publication Ack | GEA3 0xA7 | Publication acknowledged |
| Host Startup | GEA3 0xA8 | Appliance boot announcement |
| Read | GEA2 0xF0 | Read/write (direction inferred) |
| Write | GEA2 0xF1 | Read/write (direction inferred) |
| ACK | 0xE1 | Single-byte acknowledgement |

## Wire Format

```
STX(0xE2) DEST LEN SRC CMD PAYLOAD CRC16(2 bytes) ETX(0xE3)
```

- **Escaping**: bytes 0xE0-0xE3 within the frame are prefixed with 0xE0
- **CRC**: CRC-16/CCITT (polynomial 0x1021, seed 0x1021), 2 bytes appended and verified on all data between STX and ETX
- **LEN**: total logical frame length (start byte through end byte, inclusive)

### Timeline Sub-Frames

Each frame is decoded into the following sub-frames on the timeline:

| Type | Content |
|------|---------|
| `stx` | Start byte (0xE2) |
| `dest` | Destination address |
| `len` | Frame length |
| `src` | Source address |
| `cmd` | Command byte + name |
| `field` | Request ID, context, result, count, type |
| `erd` | ERD reference + human-readable name (when known) |
| `data` | Data size + payload bytes |
| `crc` | 2-byte checksum |
| `etx` | End byte (0xE3) |
| `ack` | Standalone ACK byte (0xE1) |

## References

- [esphome-gea](https://github.com/mguaylam/esphome-gea) — ESPHome component
- [tiny-gea-api](https://github.com/geappliances/tiny-gea-api) — Reference C library
- [GE Appliances ERD Documentation](https://github.com/geappliances/public-appliance-api-documentation) — ERD name database (2,186 entries embedded)
- [geabus-documentation](https://github.com/doitaljosh/geabus-documentation) — GE bus reverse-engineering notes
