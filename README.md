# UEFI-Diff

> **Guide & Preview:** [amarnl.github.io/guides/uefi-diff.html](https://amarnl.github.io/guides/uefi-diff.html) · **Hub:** [amarnl.github.io](https://amarnl.github.io/)

> **Status:** v0.1.0 Working CLI (Pure Python 3.12 stdlib, zero external dependencies)

Pure-Python BIOS/UEFI firmware image comparison CLI for comparing two `.bin`, `.rom`, or `.cap` images by 4 KB chunk hashes, Shannon entropy delta, UEFI/PE32+ signatures, and ASCII string diffs.

## Features (v0.1.0)

- **4 KB chunk hashing:** Identifies unchanged, modified, added, and removed chunks with SHA-256 and byte offsets
- **Entropy delta:** Overall and per-chunk Shannon entropy delta to spotlight newly encrypted/compressed regions
- **Firmware signatures:** Detects `_FVH` Firmware Volume headers, PE32/PE32+ executables, Intel Flash Descriptor (`0x0FF0A55A`), and well-known UEFI GUIDs
- **ASCII string diff:** Highlights added and removed printable strings between images
- **Output formats:** Human-readable text or structured JSON (`--format json`)

## Usage

```bash
# Compare two BIOS/UEFI images
python -m src.main diff old_bios.bin new_bios.bin

# Save JSON diff report
python -m src.main diff old_bios.bin new_bios.bin --format json -o diff.json
```

## Tests

```bash
python -m unittest discover -s tests
```

> **Authorized Use Only:** Intended for auditing BIOS/UEFI images on hardware you own or are authorized to inspect.
