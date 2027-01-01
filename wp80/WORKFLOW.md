# WP8.0 input inventory and extraction workflow

This workflow is the read-only input gate for the native WP8.0 project. It
validates supplied FFUs independently, extracts the MainOS trees needed by the
[import analyzer](ANALYZER.md) and later evidence checks, and keeps failed,
stale or partial trees out of those comparisons.

No complete pinned FFU input set was present in the workspace when this
tooling was corrected. Synthetic FFU/GPT/NTFS/FAT/registry fixtures cover the
workflow; real firmware probes on three retail FFUs verified the FFU geometry
and `SYSTEM\Versions` build metadata described below (see
[COMPATIBILITY.md](COMPATIBILITY.md)).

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
| mi4 | `mi4.ffu` | `work-wp80/t10` | Pinned SHA-1 `22a175b4e6a48edd32b70e0f8ab06ee81d78805b`, explicit reference disk size `10737418240` bytes, extracted build `10.0.10586.63` |
| lumia930 | `lumia930.ffu` | `work-wp80/t81` | Pinned SHA-1 `0519528ec2a9757f54946858afa3d2f248a60a41`, extracted build `8.10.14219.341` |
| icon | `icon.ffu` | `work-wp80/t80` | No pinned hash; provenance recorded by SHA-256/SHA-1 and size; extracted build must be exact Lumia Icon GDR3 Update 3 build `8.0.10521.155` |
| lumia1520 | `lumia1520.ffu` | `work-wp80/t80-lumia1520` | Optional separate donor profile; extracted build must be exact Lumia 1520 GDR3 Lumia Black build `8.0.10517.150`; board similarity is not assumed |

The two pinned SHA-1 values are the references from the root
[README](../README.md). SHA-1 is checked before extraction and SHA-256 is also
recorded in the manifest for provenance. A filename, Lumia Black label,
manifest `OSVersion`, or arbitrary 8.0 build is never treated as proof of the
expected donor: the extraction step reads `SYSTEM\Versions` from the extracted
SYSTEM hive and requires the exact profile build. In real WP8.0 GDR3, WP8.1
and WP10 firmware that key stores `MajorVersion`, `MinorVersion`,
`ParentBranchBuild` and `BuildNumber` (for example `8` / `00` / `10517` /
`150` -> `8.0.10517.150`); `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
contains stale WinPE metadata (`6.0.6001.16437`) and is not used. The donor
build choices come from the archived Microsoft WP8 Update 3 build history
(including `8.0.10517.150` and `8.0.10521.155`) and published Lumia Icon /
Lumia 1520 GDR3 reviews.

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
descriptor bounds, invalid disk geometry and GPT CRCs. FFU descriptor method 0
(disk start offset `ix * block_size`) and method 2 (end-relative offset
`size - (ix + 1) * block_size`, spanning `BlockCount` blocks) are supported.
End-relative descriptors require independently verified disk capacity: the
explicit `mi4` reference size `10737418240` bytes or manifest `[Store]`
`SectorSize * MinSectorCount` geometry; the reader never guesses capacity from
the highest forward descriptor. Overlapping descriptor writes are applied in
stream order with last-write-wins semantics, matching `scripts/ffu2img.py` and
real FFUs that rewrite the primary/backup GPT blocks. Sparse FFUs and
multiple-location/multiple-block descriptor groups are supported; only
512-byte GPT sectors are supported.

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
   parses both hives, reads the OS build from `SYSTEM\Versions` in the SYSTEM
   hive and checks it against the exact profile rule.
7. Computes a SHA-256 tree integrity digest over every extracted file (relative
   path, size and file SHA-256), records it under `tree.integrity` in a sidecar
   `work-wp80/<tree>.wp80-extract.json`, then publishes the tree, index, dumps,
   EFIESP files and sidecar.

If any step fails, the staging directory is removed and no final tree is
published. An existing result is reused as `already-extracted` only when its
sidecar input SHA-256 matches, its tree still validates, its sidecar tree
digest matches the current tree content and its outputs exist.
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

Synthetic fixtures cover FFU header/manifest/GPT reading, method-2
end-relative descriptors with explicit/manifest capacity, sparse FFUs,
multiple-block/location descriptors, overlapping last-write-wins writes,
invalid geometry, truncation, GPT CRC corruption, missing partitions, pinned
hash mismatch, exact Icon/Lumia 1520 build rejection of other 8.0/8.1 builds,
real `SYSTEM\Versions` build metadata, partial extraction without publishing,
stale result refusal and modified-tree digest detection, `--force`
replacement, repeat-run reuse, the separate Lumia 1520 profile and
missing-input manifests. Synthetic fixtures are built in memory under temp
directories and are never committed.
