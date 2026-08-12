# GE Appliances GBus Protocol Analyzer

Saleae Logic 2 High-Level Analyzer (HLA) for the GE Appliances GEA2/GEA3 serial bus protocol.

Decodes frames from the Async Serial analyzer and displays parsed message fields.

## Supported Protocols

- **GEA3** (newer appliances): full-duplex, 230400 baud, 8N1
- **GEA2** (older appliances): half-duplex, 19200 baud, 8N1

## Usage

1. Configure the **Async Serial** analyzer in Logic 2 with the correct baud rate for your appliance (230400 for GEA3, 19200 for GEA2).
2. Add this HLA, selecting the Async Serial analyzer as its input.
3. Captured frames are decoded and displayed with source/destination addresses, command types, and ERD references.

## Decoded Frame Types

| Command | Protocol | Description |
|---------|----------|-------------|
| Read Req | GEA3 0xA0 | Query an ERD value |
| Read Resp | GEA3 0xA1 | Returns ERD data |
| Write Req | GEA3 0xA2 | Set an ERD value |
| Write Resp | GEA3 0xA3 | Confirms write |
| Sub-All | GEA3 0xA4 | Subscribe to all ERDs |
| Sub-All Ack | GEA3 0xA5 | Subscription acknowledged |
| Publication | GEA3 0xA6 | ERD change broadcast |
| Pub Ack | GEA3 0xA7 | Publication acknowledged |
| Host Startup | GEA3 0xA8 | Appliance boot announcement |
| Read | GEA2 0xF0 | Read/write (direction inferred) |
| Write | GEA2 0xF1 | Read/write (direction inferred) |
| ACK | 0xE1 | Single-byte acknowledgement |

## Wire Format

```
STX(0xE2) DEST LEN SRC CMD PAYLOAD CRC16 ETX(0xE3)
```

- **Escaping**: bytes 0xE0-0xE3 within the frame are prefixed with 0xE0
- **CRC**: CRC-16/CCITT (polynomial 0x1021, seed 0x1021), appended and verified on all data between STX and ETX
- **LEN**: total logical bytes through the frame (`len(unescaped buffer) + 2`)

## References

- [esphome-gea](https://github.com/mguaylam/esphome-gea) — ESPHome component
- [tiny-gea-api](https://github.com/geappliances/tiny-gea-api) — Reference C library
- [GE Appliances ERD Documentation](https://github.com/geappliances/public-appliance-api-documentation)
