# WP8.0 GDR3 compatibility decision — Xiaomi Mi 4 LTE

**Status: BLOCKED — no complete validated real firmware input set is present.**

This document is a sanitized decision record for phase 2 of the
[WP8.0 plan](README.md). No validated real extracted trees exist under
`work-wp80/` in this workspace, so no real compatibility measurement has been
made. Synthetic fixture tests passing is not a compatibility result.

Real firmware metadata was probed read-only over HTTP ranges from archive.org
candidates while correcting the input gate (see
[Real firmware metadata probes](#real-firmware-metadata-probes)); those probes
verified FFU geometry and the registry build schema but did not complete or
validate a local ROM/tree and therefore are not compatibility measurements.

## Tool revision and inputs

- Branch: `port/wp80-gdr3`.
- Read-only import analyzer: `wp80/compare_drivers.py`.
- Input gate: `wp80/input_inventory.py`, `wp80/extract_inputs.py` and
  [WORKFLOW.md](WORKFLOW.md).
- Evidence readers: [EVIDENCE.md](EVIDENCE.md).
- Expected input identities (from the root [README](../README.md) and
  [profiles](profiles.py)):

| Input | Expected identity | Build rule | Current state |
|---|---|---|---|
| `mi4.ffu` | W10M 10586.63, pinned SHA-1 `22a175b4…805b`, reference disk size `10737418240` | `10.0.10586.63` from `SYSTEM\Versions` | Missing — pinned ROM/hash/build not verified; archive candidate `10586.1102.3063` is not a substitute |
| `lumia930.ffu` | RM-1045 WP8.1 8.10.14219.341, pinned SHA-1 `0519528e…a41` | `8.10.14219.341` from `SYSTEM\Versions` | Candidate located with exact filename and matching archive SHA-1 metadata; full local file hash/extraction not completed |
| `icon.ffu` | RM-927 WP8.0 GDR3 OS donor | exact `8.0.10521.155` from `SYSTEM\Versions` | Missing — provenance/build not verified; arbitrary 8.0 builds are rejected |
| `lumia1520.ffu` | Optional separate GDR3 donor profile | exact `8.0.10517.150` from `SYSTEM\Versions` | Candidate build verified from real SYSTEM hive (`8.0.10517.150`) via range probe; full local ROM/tree not validated and not assumed compatible |

All four inputs are reported individually by the inventory command; no donor
slot is filled with a duplicate tree.

## Real firmware metadata probes

Read-only range probes against archive.org candidates (no full local ROM set,
no extracted full trees, no compatibility measurements):

- **Lumia 1520 RM-937 `RM937_1028.3534.1343.0000_RETAIL_eu_euro1_970_00_317476_prd_signed.ffu`**
  (1,578,237,952 bytes, archive SHA-1 metadata `665400710b…66f8`): manifest
  `[Store]` has `SectorSize = 512`, `MinSectorCount = 20971520`
  (10,737,418,240 bytes), matching `build.sh`'s Mi 4 explicit size. Real FFU
  descriptors use methods 0 and 2, have 12,035 data blocks and three
  overlapping GPT/backup-GPT rewrites (last-write-wins). Real
  `SYSTEM\Versions` values: `MajorVersion=8`, `MinorVersion=00`,
  `ParentBranchBuild=10517`, `BuildNumber=150`, `Label=WP8_CXE_GDR3` ->
  **`8.0.10517.150`**. Real `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
  contains stale WinPE `6.0.6001.16437`; EFIESP `mobilestartup.efi` PE product
  version is `6.2.9200.16672`. Neither is the WP OS build.
- **Lumia 930 RM-1045 `RM1045_02540.00019.15234.50006_RETAIL_prod_signed_1012_02699D_000-DE.ffu`**
  (1,867,382,784 bytes, archive SHA-1 metadata
  `0519528ec2a9757f54946858afa3d2f248a60a41`, matching the pinned hash):
  manifest `[Store]` has `SectorSize = 512`, `MinSectorCount = 25165824`
  (12,884,901,888 bytes), 14,240 data blocks and three overlapping rewrites.
  Real `SYSTEM\Versions` values: `MajorVersion=8`, `MinorVersion=10`,
  `ParentBranchBuild=14219`, `BuildNumber=341`, `Label=WPB_CXE_R1` ->
  **`8.10.14219.341`**.
- **HP Elite x3 MR5 W10M** `MR5_Elite_x3-retail-0002.0000.0037.0001-signed_0002.0000.0037.0001.ffu`:
  manifest `OSVersion = 8.15.14393.953` differs from real
  `SYSTEM\Versions` (`MajorVersion=10`, `MinorVersion=0`,
  `ParentBranchBuild=14393`, `BuildNumber=953` -> **`10.0.14393.953`**),
  confirming WP10 uses the same `SYSTEM\Versions` layout.
- **Xiaomi Mi 4 W10M `10586.1102.3063.Retail.zip`** (archive SHA-1
  `1c277b4b…12f2`): contains build `10586.1102`, not pinned `10586.63`; its
  FFU manifest `[Store]` gives `SectorSize = 512`,
  `MinSectorCount = 20971520` -> 10,737,418,240 bytes and `OSVersion` field
  `8.15.13053.0` (not the OS build). It is not accepted for `mi4.ffu`.

The partial local artifacts/probe caches stay under ignored `work-wp80/`;
no raw firmware or device identifiers are committed. Full local SHA-1 and
complete tree extraction remain required before any real measurement.

## Reproduction commands

```sh
mkdir -p work-wp80/inputs work-wp80/reports
python3 wp80/input_inventory.py --inputs work-wp80/inputs --reports work-wp80/reports
python3 wp80/extract_inputs.py --inputs work-wp80/inputs --work work-wp80 --reports work-wp80/reports
python3 wp80/compare_drivers.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/drivers.csv
python3 wp80/evidence_report.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/evidence.json
python3 -m unittest discover -s wp80/tests
```

## Measured results

No real measurements are available:

- WP8.1 control (69-driver / 68-resolved / `qccdi8974.sys` reconciliation):
  **not measured — ROM missing**. No count or exception is hard-coded in the
  tools.
- WP8.0 import differences: **not measured — donor ROM missing**.
- Driver ownership/catalog evidence: **not measured — extracted Mi 4 tree
  missing**. Catalog matching is hash evidence only; signature trust chains
  remain unverified by standard-library readers.
- SYSTEM hive services, boot order, hardware IDs and DriverDatabase packages:
  **not measured — extracted trees missing**.
- KMDF/framework versions: **not measured — extracted trees missing**.
- ACPI table/device comparison: **not measured — donor blobs missing and
  their real extraction location is unverified**.

Synthetic tests currently cover the readers and error paths only; they do not
substitute for firmware measurements.

## Unresolved boot-critical dependencies and package choices

No per-device package choice is proposed yet. Every boot-critical dependency
remains unknown until the three validated trees exist and the evidence report
is reviewed. In particular, unresolved questions are:

- Which Mi 4 `.sys` candidates are the historical comparable vendor subset
  versus inbox drivers, using catalog hash and registry package evidence.
- Whether the WP8.1 control reproduces the documented import result and
  explains `qccdi8974.sys` via provider/scope evidence rather than a special
  case.
- Whether storage, bus, interrupt, clock and power services/dependencies exist
  in the WP8.0 GDR3 donor, and whether hardware IDs/packages match.
- Whether the WP8.0 donor provides the required KMDF framework and compatible
  catalog coverage/trust for each Mi 4 package.
- Whether ACPI device descriptions and board-specific devices match for each
  proposed package.

## Next experiment

1. Supply complete local `mi4.ffu`, `lumia930.ffu` and `icon.ffu` (or evaluate
   a complete local `lumia1520.ffu` `8.0.10517.150` as its own profile) under
   `work-wp80/inputs`. Verify local SHA-1 hashes against the pinned hashes for
   Mi 4/Lumia 930; do not substitute the Mi 4 `10586.1102` archive candidate.
2. Run `input_inventory.py` and inspect the manifest for missing, mismatched,
   truncated, invalid-geometry or wrong-version inputs before extraction.
3. Run `extract_inputs.py`; confirm each published tree is linked to its input
   hash, exact `SYSTEM\Versions` build and recorded tree integrity digest, and
   inspect extraction diagnostics.
4. Run `compare_drivers.py` and `evidence_report.py`; reconcile the WP8.1
   control and per-device blockers, distinguishing missing symbols, unavailable
   providers and unexamined dependencies.
5. Only after boot-critical dependencies are explained may phase 3 offline
   image assembly be evaluated. The separate `wp80/build_preflight.py`
   entry point, [write guard](BUILD_GUARDS.md) and battery provisioning check
   are ready to validate proposed inputs/plans; preflight now binds sidecar
   hashes to the input inventory/source FFU and re-verifies extracted tree
   content. They never assemble or flash an image. No physical device write or
   flash is authorized by this document.
