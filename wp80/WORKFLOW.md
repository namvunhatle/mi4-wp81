# WP8.0 input inventory and extraction workflow

This workflow is the read-only input gate for the native WP8.0 project. It
validates supplied FFUs independently, extracts the MainOS trees needed by the
[import analyzer](ANALYZER.md) and later evidence checks, and keeps failed,
stale or partial trees out of those comparisons.

No FFU was present in the workspace when this tooling was written. All checks
below were exercised with synthetic FFU/GPT/NTFS/FAT/registry fixtures.

## Dependencies

- Python 3.8 or newer, standard library only.
- The existing read-only `scripts/tree.py` / `scripts/rntfs.py` NTFS/GPT walker
  is reused for the MainOS tree walk and diagnostics.
- The workflow itself needs no `ntfs-3g`, `mtools`, `hivex`, `qdl` or root
  privileges. It only reads the input FFUs and writes under the work dir.

## Profiles and expected inputs

Profiles live in `wp80/profiles.py`.

| Profile | Input file | Output tree | Identity / acceptance |
|---|---|---|---|
| mi4 | `mi4.ffu` | `work-wp80/t10` | Pinned SHA-1 `22a175b4e6a48edd32b70e0f8ab06ee81d78805b`, extracted build `10.0.10586.63` |
| lumia930 | `lumia930.ffu` | `work-wp80/t81` | Pinned SHA-1 `0519528ec2a9757f54946858afa3d2f248a60a41`, extracted build `8.10.14219.341` |
| icon | `icon.ffu` | `work-wp80/t80` | No pinned hash; provenance recorded by SHA-256/SHA-1 and size; extracted build must be WP8.0 GDR3 (`8.0.10512.x`) |
| lumia1520 | `lumia1520.ffu` | `work-wp80/t80-lumia1520` | Optional separate donor profile; same WP8.0 GDR3 build rule; board similarity is not assumed |

The two pinned SHA-1 values are the references from the root
[README](../README.md). SHA-1 is checked before extraction and SHA-256 is also
recorded in the manifest for provenance. A filename or Lumia Black label is
never treated as proof of GDR3: the extraction step reads
`SOFTWARE\Microsoft\Windows NT\CurrentVersion` from the extracted SOFTWARE
hive, records the raw metadata and rejects 8.1 or non-GDR3 8.0 builds.

## Commands

From the repository root:

```sh
mkdir -p work-wp80/inputs work-wp80/reports

python3 wp80/input_inventory.py \
  --inputs work-wp80/inputs --reports work-wp80/reports

python3 wp80/extract_inputs.py \
  --inputs work-wp80/inputs --work work-wp80 --reports work-wp80/reports
```

Useful options:

- `extract_inputs.py --only icon` processes only selected comma-separated
  profiles, for example while waiting for the remaining ROMs.
- `extract_inputs.py --force` re-extracts over a stale/mismatched existing
  result, but only after a fresh staged extraction validates successfully.

`input_inventory.py` writes `work-wp80/reports/inputs.json`.
`extract_inputs.py` writes `work-wp80/reports/extractions.json`. Both exit 0
only when every required selected profile is valid/complete; missing inputs
are still reported individually and any available valid profile is processed.
The optional `lumia1520` profile does not make the default run fail when
absent.

## Inventory checks

For each profile the inventory command records presence, filename, size,
SHA-1, SHA-256, pinned-hash comparison, FFU header/security/manifest hints,
primary/backup GPT fields, all non-empty GPT entries and MainOS/Data/EFIESP
partition bounds. It reports:

- `missing` — file not supplied;
- `verified` — pinned SHA-1 matches, FFU and GPT are readable and required
  partitions exist;
- `ready` — FFU/GPT valid and required partitions exist, but provenance has
  no pinned hash (Icon/Lumia 1520) and the build still needs extracted
  metadata verification;
- `hash-mismatch`, `invalid-ffu`, `invalid-gpt`, `missing-partitions`,
  `not-a-file`, `unreadable` — rejected before extraction.

A missing/corrupt backup GPT or overlapping partition ranges is recorded as a
warning in the local manifest. FFU integrity is checked for truncation,
descriptor bounds, block-map consistency and GPT CRCs. Only FFU forward
(method 0) descriptors and 512-byte GPT sectors are supported; unsupported
descriptors fail clearly.

## Extraction and validation

For each available valid profile, `extract_inputs.py`:

1. Re-runs the hash/FFU/GPT preflight and rejects mismatches before reading
   any partition.
2. Extracts into a temporary `.staging-<profile>-*` directory under the work
   dir. The source FFU is only opened read-only.
3. Dumps `MainOS.ntfs`, `Data.ntfs` (sparse) and `EFIESP.fat` under
   `work-wp80/dumps/<profile>/`.
4. Walks the MainOS NTFS tree with the read-only `scripts/tree.py` walker,
   fails on any walk/file diagnostic issue (the equivalent of a non-zero
   `tree.py` issue count), and writes the lower-case tree and `.idx` file.
5. Extracts the EFIESP FAT12/FAT16 contents under
   `work-wp80/efiesp/<profile>/`. FAT32 is rejected explicitly.
6. Verifies `Windows/System32`, `Windows/System32/Drivers`,
   `Windows/System32/config/system` and `config/software` (case-insensitive),
   parses both hives, reads the OS build from extracted SOFTWARE metadata and
   checks it against the profile rule.
7. Writes a sidecar `work-wp80/<tree>.wp80-extract.json`, then publishes the
   tree, index, dumps, EFIESP files and sidecar.

If any step fails, the staging directory is removed and no final tree is
published. An existing result is reused as `already-extracted` only when its
sidecar input SHA-256 matches, its tree still validates and its outputs exist.
A stale, partial or mismatched result is refused unless `--force` is given;
with `--force` the old result is replaced only after the new staged extraction
validates.

Outputs for a completed profile (example `icon`):

```text
work-wp80/t80/                           MainOS tree, lower-case paths
work-wp80/t80.idx                        tree path index
work-wp80/t80.wp80-extract.json          local extraction/build manifest
work-wp80/dumps/icon/{MainOS.ntfs,Data.ntfs,EFIESP.fat}
work-wp80/efiesp/icon/                   extracted EFIESP FAT files
```

All of `work-wp80/` remains ignored by Git.

## Tests

```sh
python3 -m unittest discover -s wp80/tests
```

Synthetic fixtures cover FFU header/manifest/GPT reading, truncation, GPT CRC
corruption, missing partitions, pinned hash mismatch, Icon 8.1/older-8.0
rejection, partial extraction without publishing, stale result refusal,
`--force` replacement, repeat-run reuse, the separate Lumia 1520 profile and
missing-input manifests. Synthetic fixtures are built in memory under temp
directories and are never committed.
