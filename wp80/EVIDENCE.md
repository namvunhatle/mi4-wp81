# Offline compatibility evidence toolkit

This toolkit collects the phase 2 evidence checks that sit beside the
[import analyzer](ANALYZER.md). It is read-only, uses Python's standard library
only, and never treats a hash match as signature verification or an `imports-ok`
result as proof of bootability.

No complete validated real FFU input set is present in this workspace. Every
reader below has synthetic tests; real measurements are recorded as
unavailable/unknown until the inputs in [WORKFLOW.md](WORKFLOW.md) are supplied
and extracted. Real firmware metadata probes (outside the compatibility
readers) confirmed that WP8.0/WP8.1/WP10 OS build IDs live in
`SYSTEM\Versions` (`MajorVersion`, `MinorVersion`, `ParentBranchBuild`,
`BuildNumber`), not in stale WinPE `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
data; see [COMPATIBILITY.md](COMPATIBILITY.md).

## Commands

Run the input gate first:

```sh
python3 wp80/input_inventory.py --inputs work-wp80/inputs --reports work-wp80/reports
python3 wp80/extract_inputs.py --inputs work-wp80/inputs --work work-wp80 --reports work-wp80/reports
```

Then generate the local evidence report and the import comparison:

```sh
python3 wp80/evidence_report.py \
  --mi4 work-wp80/t10 --wp81 work-wp80/t81 --wp80 work-wp80/t80 \
  --out work-wp80/reports/evidence.json

python3 wp80/compare_drivers.py \
  --mi4 work-wp80/t10 --wp81 work-wp80/t81 --wp80 work-wp80/t80 \
  --out work-wp80/reports/drivers.csv
```

Optional ACPI blobs, once their real location in a donor image has been
verified, can be compared with:

```sh
python3 wp80/evidence_report.py \
  --mi4 work-wp80/t10 --wp81 work-wp80/t81 --wp80 work-wp80/t80 \
  --out work-wp80/reports/evidence.json \
  --acpi-left extracted/acpi/phone.acpi --acpi-right extracted/acpi/donor.acpi
```

The evidence report writes only local artifacts under the ignored `work-wp80/`
directory. `wp80/COMPATIBILITY.md` is the sanitized review document; it remains
explicitly blocked/unknown until real inputs exist.

## Evidence sections

### Ownership and binary inventory (`ownership.py`, `catalog.py`)

- Inventories `.sys` candidates using the analyzer's rule, HAL extensions
  (`halext*` under System32) and kernel-mode/boot DLLs separately.
- A boot DLL is a System32 PE that imports a kernel provider
  (`ntoskrnl.exe`, `ntkrnlmp.exe`, `ntkrnlpa.exe`, `hal.dll`, `wdfldr.sys`) or
  exports `DriverEntry`. This is evidence-based, not a filename allow-list.
- Computes raw SHA-1/SHA-256 and PE Authenticode hashes, and matches them
  against hash records found in `.cat` files under
  `Windows/System32/catroot`.
- Catalog filename prefixes (`Microsoft...` vs other) produce
  `catalog_owner_evidence` (`inbox`, `vendor` or `unknown`). This is
  **hash-match evidence only**: every result carries `signature_verified:
  false` and `signature_verification: "not-performed"`. PKCS#7 trust-chain
  verification is not implemented in the standard-library workflow.
- Compares Mi 4 driver ownership/presence against WP8.1 and WP8.0 without
  hard-coding the historical 69-driver count.

### WP8.1 control reconciliation (`control.py`)

- Runs the existing full analyzer logic and a kernel-only filter
  (`ntoskrnl.exe`, `ntkrnlmp.exe`, `ntkrnlpa.exe`, `hal.dll`) separately.
- Reports drivers where full and kernel-only outcomes differ, including
  non-kernel missing providers, so the documented 68 resolved drivers and the
  `qccdi8974.sys` observation can be reconciled without suppressing failures or
  hard-coding counts.

### SYSTEM hive boot dependencies (`bootdeps.py`, `registry.py`)

- Reads the hive offline with a read-only `regf` reader (nk/vk/li/lf/lh/ri,
  resident/non-resident/big-data values).
- Identifies the active `ControlSet` through `Select\Current`, reporting
  conflicts/missing sets explicitly.
- Parses services: start type (`boot`, `system`, `auto`, `demand`, `disabled`),
  type flags (kernel/file-system driver, adapter, Win32 service, etc.), load
  group, tag, image path, and `DependOnService`/`DependOnGroup`.
- Produces a dependency-aware boot service order using
  `ServiceGroupOrder`/`GroupOrder` and tags; reports missing dependencies and
  dependency cycles. Priority triage labels storage, interrupt, bus, clock,
  power, display and touch candidates from group/name keywords.
- Parses `DriverDatabase` packages, INF entries, driver files and device-ID
  package bindings, and compares service/device-ID/package sets between Mi 4,
  WP8.1 and WP8.0 trees.
- ACPI enumeration is not guessed from the registry; ACPI blob comparison is
  a separate optional input (`acpi.py`).

### Framework and trust (`framework.py`, `catalog.py`)

- Finds framework files (`wdf01000.sys`, `wdfldr.sys`) and reads PE version
  metadata to report available KMDF versions per tree.
- Flags Mi 4 drivers importing WDF modules or carrying explicit
  `KmdfVersion`/`WdfVersion` metadata. An explicit required version is compared
  against WP8.1 and WP8.0 when both sides are known; otherwise the result is
  explicitly `requirement-unknown` or `unavailable-evidence`.
- Reports catalog coverage per driver in each tree using hash evidence only:
  `hash-match-unverified-signature`, `no-hash-match`, or
  `unknown-no-catalogs`. Signature verification remains a known unsupported
  check and is never fabricated.

### ACPI table/device comparison (`acpi.py`)

- Parses checksum-valid ACPI table headers from a supplied raw blob and
  extracts simple `_HID`/`_CID` string/EISA identifiers from DSDT/SSDT AML.
- Compares table byte identity and device-ID set differences between two
  blobs.
- The AML scan is deliberately limited (not a complete AML parser), and the
  location of ACPI blobs inside an FFU/extracted tree is not assumed until
  verified against real firmware.

## Tests

All readers are covered by synthetic tests that run without firmware:

```sh
python3 -m unittest discover -s wp80/tests
```

Coverage includes catalog hash-vs-signature separation, ownership/boot-DLL/HAL
inventory, kernel-only control reconciliation, active control-set/service/
dependency/boot-order/DriverDatabase parsing and missing/conflicting hive
evidence, KMDF version reporting, catalog coverage unknowns, ACPI table and
device-ID comparison, and the combined evidence report CLI including missing
input errors.
