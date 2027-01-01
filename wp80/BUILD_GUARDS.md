# WP8.0 offline build guards and preflight

Phase 3 image assembly remains blocked: there are no validated real extracted
trees or donor schema measurements yet, and this workflow must not invent a
registry merge or flash image. The independent guard tools below are
implemented and tested with synthetic fixtures so that real assembly work can
use them without touching the physical phone.

The root WP8.1 `build.sh` and `flash.sh` scripts are unchanged.

## Separate WP8.0 entry point: `build_preflight.py`

```sh
python3 wp80/build_preflight.py \
  --mi4 work-wp80/t10 --wp81 work-wp80/t81 --wp80 work-wp80/t80 \
  --inputs work-wp80/inputs --inventory work-wp80/reports/inputs.json \
  --out-dir work-wp80/build \
  --compatibility-reviewed
```

`--inputs` and `--inventory` default to `work-wp80/inputs` and
`work-wp80/reports/inputs.json`, but may be supplied explicitly.

- Requires complete extraction sidecars (`*.wp80-extract.json`) for the
  standard `mi4`/`lumia930`/`icon` profiles; re-validates each tree's
  System32/Drivers/SYSTEM/SOFTWARE and exact build rule.
- Re-validates provenance: sidecar input filename/size/SHA-1/SHA-256 must be
  well-formed (literal `"unverified"` or malformed values block), match the
  profile pin (when present), match the matching entry in the input inventory
  manifest, and match a fresh hash of the source input FFU under `--inputs`.
  It also recomputes the SHA-256 tree integrity digest over every extracted
  file and blocks if the sidecar digest is missing/malformed or any tree file
  changed. A modified tree, sidecar, inventory, or source input cannot report
  `preflight-ok`.
- Collects the [evidence report](EVIDENCE.md) and lists review items.
- Refuses to report `preflight-ok` unless `--compatibility-reviewed` is given;
  without it status is `review-required`.
- Optionally validates a proposed write plan against the target FFU GPT
  (`--target-ffu`, `--plan`, plus explicit `--allow-gpt` /
  `--allow-uefi-variables` only after review) and battery provisioning
  (`--mi4-efiesp`, `--target-efiesp`, optional `--donor-efiesp`).
- Writes `work-wp80/build/preflight.json` and always records
  `image_assembly_performed: false` and `device_writes_performed: false`.
  It never calls `flash.sh` or writes an image.

Statuses: `blocked` (tree/sidecar/guard failure), `review-required`
(structural checks passed but compatibility review flag absent), or
`preflight-ok` (structural preflight passed; still no image assembly).

## GPT / write-range guard: `write_guard.py`

```sh
python3 wp80/write_guard.py --target-ffu work-wp80/inputs/mi4.ffu \
  --plan proposed-writes.json --out work-wp80/reports/write-guard.json
```

Plan format: a JSON list (or `{"writes": [...]}`) of
`{"label": "...", "start_sector": N, "sector_count": N}` entries, optionally
with `sector_size` (must be 512).

The guard:

- Verifies the target GPT header/entries CRC fields, primary/backup presence
  and consistency, overlap absence, and partition bounds.
- Maps every proposed sector range to GPT regions/partitions.
- By default only allows writes fully contained in `MainOS`, `Data` and
  `EFIESP`.
- Always rejects writes to protected partitions matching bootloader,
  TrustZone, RPM, PLAT, modem, PERSIST, FSG/FSC, calibration/device-data
  names and exact `UEFI`/boot names.
- Rejects unclassified partitions (for example `DPP`) unless a future reviewed
  policy explicitly adds them.
- Requires `--allow-gpt` for GPT primary/backup region writes and
  `--allow-uefi-variables` for `UEFI_BS_NV`/`UEFI_RT_NV` writes.
- Rejects ranges spanning partition boundaries, out-of-disk ranges, invalid
  sector sizes/counts and overlapping proposed ranges.

## Battery provisioning guard: `provisioning.py`

```sh
python3 wp80/provisioning.py --mi4-efiesp work-wp80/efiesp/mi4 \
  --target-efiesp work-wp80/efiesp/target \
  --donor-efiesp work-wp80/efiesp/lumia930 \
  --out work-wp80/reports/provisioning.json
```

From the reference build's battery file list, `BATTERY.PROVISION` and
`batt_soc100_950mA.efi` must exist in the Mi 4 source and match the target
byte for byte (SHA-256 recorded). Related donor battery files (`battery.json`,
`PmicBattChg.cfg`, `UefiChargerConf.bin`) may not remain in the target unless
they also match a Mi 4 source file. The guard compares extracted files only;
it does not inspect or modify a flash image.

## Still blocked

Actual WP8.0 registry merge, `mkmain`/`mkflash` adaptation, BCD reference
comparison, filesystem/boot-file verification and image assembly require the
real extracted trees and their observed schema. The WP8.1 regression build
also cannot run here without the two unavailable ROMs; no non-`wp80/` scripts
were changed.

## Tests

`wp80/tests/test_build_guards.py` covers protected/unclassified/GPT/UEFI
write decisions, overlap/bounds/geometry rejection, inconsistent GPT,
provisioning byte-for-byte behavior and CLI exit codes, and build-preflight
statuses and blocking with synthetic trees, sidecars, source inputs, input
inventory, target FFU and write plans. Provenance tests cover literal
`"unverified"` sidecar hashes, mismatched sidecar/inventory/source hashes,
modified extracted-tree content and modified source inputs.
