# UEFI-Diff

> **Status:** Early Scaffold / Planning

Compare two BIOS/UEFI firmware images (`.bin`, `.rom`, `.cap`) to highlight **changed DXE drivers, NVRAM variables, Secure Boot certs, and Intel ME/IFWI regions** between vendor updates or SPI dumps.

## Planned Features

- Structural parsing via `uefi-firmware-parser`
- Side-by-side diff of volumes, DXE modules, and GUIDs
- Security flag summary (`sbverify`, Secure Boot keys, unsigned modules)
- Clean HTML / Markdown diff report

> **Authorized Use Only:** Intended for auditing BIOS/UEFI images on hardware you own or are authorized to inspect.
