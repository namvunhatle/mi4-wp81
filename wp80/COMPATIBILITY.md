# WP8.0 GDR3 compatibility decision — Xiaomi Mi 4 LTE

**Status: BLOCKED — no real firmware inputs are present.**

This document is a sanitized decision record for phase 2 of the
[WP8.0 plan](README.md). No FFU was present in `work-wp80/inputs` when this
revision was written, so no real compatibility measurement has been made.
Synthetic fixture tests passing is not a compatibility result.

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
| `mi4.ffu` | W10M 10586.63, pinned SHA-1 `22a175b4…805b` | `10.0.10586.63` | Missing — hash/build not verified |
| `lumia930.ffu` | RM-1045 WP8.1 8.10.14219.341, pinned SHA-1 `0519528e…a41` | `8.10.14219.341` | Missing — hash/build not verified |
| `icon.ffu` | RM-927 WP8.0 GDR3 candidate donor | `8.0.10512.x` from extracted SOFTWARE metadata | Missing — provenance/build not verified |
| `lumia1520.ffu` | Optional separate GDR3 donor profile | `8.0.10512.x` from extracted SOFTWARE metadata | Missing — not assumed compatible |

All four inputs are reported individually as missing by the inventory command;
no donor slot is filled with a duplicate tree.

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

1. Supply `mi4.ffu`, `lumia930.ffu` and `icon.ffu` (or evaluate
   `lumia1520.ffu` as its own profile) under `work-wp80/inputs`.
2. Run `input_inventory.py` and inspect the manifest for missing, mismatched,
   truncated or wrong-version inputs before extraction.
3. Run `extract_inputs.py`; confirm each published tree is linked to its input
   hash and extracted build, and inspect extraction diagnostics.
4. Run `compare_drivers.py` and `evidence_report.py`; reconcile the WP8.1
   control and per-device blockers, distinguishing missing symbols, unavailable
   providers and unexamined dependencies.
5. Only after boot-critical dependencies are explained may phase 3 offline
   image assembly be evaluated. The separate `wp80/build_preflight.py`
   entry point, [write guard](BUILD_GUARDS.md) and battery provisioning check
   are ready to validate proposed inputs/plans; they never assemble or flash
   an image. No physical device write or flash is authorized by this
   document.
