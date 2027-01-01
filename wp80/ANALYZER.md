# Offline driver import comparison

`compare_drivers.py` is the first implementation step of phase 2 in the
[WP8.0 plan](README.md). It checks only whether each Xiaomi Mi 4 driver's PE
imports resolve in the two donor OS trees. It is not a compatibility
certificate and does not prove that a driver binds to hardware or boots.

## Dependencies

- Python 3.8 or newer.
- Standard library only (no `pefile`, `lief`, `hivex`, or other packages).
- Three already-extracted, read-only MainOS directory trees. Extracting FFU
  images is outside this tool.

Firmware, extracted trees and generated reports stay under the ignored
`work-wp80/` directory and are never committed.

## Usage

From the repository root, once `work-wp80/t10`, `work-wp80/t81` and
`work-wp80/t80` contain extracted MainOS trees:

```sh
python3 wp80/compare_drivers.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/drivers.csv
```

Each input must contain a case-insensitive `Windows/System32` directory
(`tree.py` extracts lower-case paths, so `windows/system32` is accepted too).
Missing or non-directory inputs stop with a non-zero exit status and name the
bad path. The output parent directory is created when needed.

Run the synthetic tests with:

```sh
python3 -m unittest discover -s wp80/tests
```

## What is inventoried

The Mi 4 driver candidate set is every regular file whose name ends in `.sys`
(case-insensitive):

1. directly in `Windows/System32`, and
2. recursively under `Windows/System32/Drivers`.

Rows are ordered by the driver path relative to `Windows/System32`, sorted
case-insensitively with a case-sensitive tie-breaker. The inventory is derived
from the tree, not from a hard-coded list or count. Kernel `.dll`/HAL-extension
files and other PE binaries outside those two rules are not included in this
pass.

For each driver, `provider` is filled from PE version metadata (`CompanyName`,
falling back to `ProductName`) when readable. When that metadata names
Microsoft the notes include `origin=inbox`; another named provider gives
`origin=vendor`. Without readable version metadata both provider and
origin stay unknown. This is metadata evidence only, not signature or catalog
verification.

## Import resolution rules

- Both PE32 and PE32+ images are parsed. Malformed headers, sections, import
  tables or export tables raise an error for that file instead of yielding
  partial evidence.
- Provider lookup is case-insensitive, taking the imported DLL basename. It
  searches `Windows/System32/Drivers` first, then `Windows/System32`. A module
  name without an extension is tried with `.dll`, `.sys`, `.exe`, then the
  bare name. Forwarder targets without an extension are displayed with `.dll`.
- Named and ordinal imports are resolved from the provider's export name and
  ordinal tables. Ordinal imports are shown as `module!#123`.
- Forwarded exports are followed recursively (up to 32 links) with cycle
  detection per chain. Both `MODULE.Symbol` and `MODULE.#Ordinal` forwarder
  forms are supported.
- Regular and delay-load imports are both checked; delay-load presence is
  noted in the row.

## CSV columns and values

The header is the one defined in [README.md](README.md):

```text
driver,package,hardware_id,start_type,provider,missing_wp81,missing_wp80,kmdf_required,catalog,status,notes
```

- `driver` — path relative to `Windows/System32` using `/`, for example
  `Drivers/qccdi8974.sys`.
- `package`, `hardware_id`, `start_type`, `kmdf_required`, `catalog` — always
  `unknown` in this pass. Registry, package, hardware-ID, KMDF and catalog
  checks are explicit follow-up work.
- `provider` — `CompanyName`, else `ProductName`, from readable PE version
  metadata, otherwise `unknown`.
- `missing_wp81`, `missing_wp80` — compared independently per OS:
  - empty when every import was examined and resolved;
  - a semicolon-separated list of `module!symbol` or `module!#ordinal` entries
    when examined imports are missing;
  - the literal `unknown` when at least one dependency could not be examined
    (missing provider, unreadable provider, forwarder cycle, malformed
    forwarder, or depth limit). Missing-symbol findings and the reason for the
    unknown result are recorded in `notes`.
- `status`:
  - `imports-ok` — every import examined and resolved in both OS trees;
  - `missing-imports` — all imports examined, at least one symbol missing in
    either OS (symmetric difference is visible in the two missing columns);
  - `unknown` — at least one OS had unavailable or unreadable evidence;
  - `unreadable` — the driver itself is not a readable PE image.
- `notes` — semicolon-separated evidence and diagnostics, for example
  `origin=vendor`, `wp80: missing provider qcdiag.dll`,
  `wp81: forwarder cycle: a.dll!X -> b.dll!Y -> a.dll!X`, or
  `driver parse error: ...`.

A missing provider is never reported as a missing symbol: unavailable
evidence yields `unknown` in that OS's missing column. When a forwarder exists
but its final target symbol is absent, the original imported symbol is listed
as missing and `notes` shows the forwarder chain. A caller must not treat a
resolved import set as proof that the driver works on hardware.

## Remaining validation and unknowns

This pass intentionally leaves open:

- package ownership, hardware IDs, service start types, service dependency
  order and SYSTEM hive registration (`DriverDatabase`, boot services, ACPI);
- KMDF version requirements and framework availability in the WP8.0 donor;
- catalog coverage and signature verification, and stronger vendor-vs-inbox
  classification from signed catalogs;
- kernel `.dll`/HAL-extension candidates outside the `.sys` inventory rule;
- real-firmware validation and reconciliation with the documented 69-driver
  WP8.1 baseline and the `qccdi8974.sys` observation. No counts or driver
  exceptions are hard-coded in the analyzer.

## Synthetic test coverage

`wp80/tests/pe_builder.py` constructs small PE32/PE32+ fixtures in memory.
`wp80/tests/test_compare_drivers.py` covers matching imports, a WP8.1-only
export, a missing provider, named/ordinal imports, named/ordinal forwarding,
a missing forwarded target, forwarder-to-missing-provider, forwarder cycles
(including self-cycles), malformed drivers/providers, delay-load imports,
stable CSV ordering/columns and clear errors for missing input directories.
