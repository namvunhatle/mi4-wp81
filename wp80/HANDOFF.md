# Agent handoff — native Windows Phone 8.0 GDR3 on Xiaomi Mi 4 LTE

**Start here.** Continue on `port/wp80-gdr3`. The target is the 16 GB
`lte_ct` Mi 4 already running Windows firmware. Keep the GDR3 loader,
kernel and userland together. Preserve the working WP8.1 path on `main`.

**Current checkpoint.** Commit `e883f1c` implemented the offline PE import
comparison (11 synthetic tests). Commit `f2e02a2` implemented the read-only
input inventory and reproducible extraction workflow in
[WORKFLOW.md](WORKFLOW.md). Commit `9b22cb8` implemented the offline evidence
readers and report in [EVIDENCE.md](EVIDENCE.md). Commit `cbabac8` added the
phase 3 offline guards/preflight in [BUILD_GUARDS.md](BUILD_GUARDS.md);
`c247afa` recorded the handoff. The review-correction pass after `c247afa`
fixed FFU method-2/capacity geometry, sidecar/inventory/source/tree-integrity
provenance in preflight, exact donor builds, and real `SYSTEM\Versions` build
extraction; all 66 WP8.0 synthetic tests pass.

No complete validated real input set is present locally: `work-wp80/inputs`
contains no fully downloaded pinned Mi 4/Lumia 930/Icon ROM and no real trees
were published under `work-wp80/t10`, `t81`, `t80` or `t80-lumia1520`. The
ignored local manifests therefore still record missing/unvalidated trees.
Read-only remote range probes verified real firmware metadata and geometry
(see [COMPATIBILITY.md](COMPATIBILITY.md)): real Lumia 1520 GDR3
`SYSTEM\Versions` is `8.0.10517.150`; real Lumia 930 WP8.1 is
`8.10.14219.341`; WP10 uses the same schema; the Lumia 930 archive candidate
filename/SHA-1 metadata matches the pin but full local hash verification is
pending. Real compatibility, boot and hardware remain unverified. There is no
WP8.0 image. The root build and flash scripts are WP8.1 only.

Runnable commands:

```sh
python3 wp80/input_inventory.py --inputs work-wp80/inputs --reports work-wp80/reports
python3 wp80/extract_inputs.py --inputs work-wp80/inputs --work work-wp80 --reports work-wp80/reports
python3 wp80/compare_drivers.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/drivers.csv
python3 wp80/evidence_report.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/evidence.json
python3 wp80/build_preflight.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --inputs work-wp80/inputs \
  --inventory work-wp80/reports/inputs.json \
  --out-dir work-wp80/build --compatibility-reviewed
python3 -m unittest discover -s wp80/tests
```

Completed offline readers/guards: input inventory/extraction with build
metadata verification; catalog hash evidence (explicitly not signature
verification); driver/HAL/boot-DLL inventory; kernel-only vs full import
control; active-control-set/service/dependency/boot-order/DriverDatabase/
device-ID comparison; KMDF framework version evidence; catalog coverage;
optional ACPI table/device comparison; GPT/both-copy and protected-partition
write-range guard; battery provisioning byte comparison; separate WP8.0
preflight entry point under `work-wp80/build` that never assembles or flashes
an image. [COMPATIBILITY.md](COMPATIBILITY.md) is the sanitized decision
record and is explicitly **BLOCKED** pending real FFUs; no fabricated results,
counts or package choices are recorded.

**Genuine blocker / next runnable task.** Offline tooling and review
corrections are complete for the currently available workspace. Real phase 2
measurements, actual WP8.0 registry/image assembly, BCD/filesystem validation
and WP8.1 regression builds require complete locally validated ROMs
(`mi4.ffu`, `lumia930.ffu`, `icon.ffu`, or a separate `lumia1520.ffu` exact
build `8.0.10517.150`) and phase 3 schema review. The exact pinned Mi 4
`10586.63` ROM was not found; the archive `10586.1102` candidate is not a
substitute. The Lumia 930 archive candidate matches the expected filename and
pinned SHA-1 metadata but still needs full local download/hash verification;
the Lumia 1520 GDR3 candidate's build was verified from its real SYSTEM hive
via range probes but the full ROM/tree is not locally validated. When complete
ROMs arrive, run the inventory/extraction commands, then `compare_drivers.py`
and `evidence_report.py`, reconcile the documented 69-driver WP8.1 control
without hard-coding counts, complete the compatibility decision, and only
then adapt the image builder. Hardware work remains a separate explicitly
authorized session; never flash the device without approval.

## 0. Resume safely

Use the existing checkout at `~/WP8-Mi4` when available. On a new machine:

```sh
git clone --branch port/wp80-gdr3 https://github.com/namvunhatle/mi4-wp81.git ~/WP8-Mi4
```

From the project root:

```sh
git status -sb
git log -3 --oneline
python3 -m unittest discover -s wp80/tests
mkdir -p work-wp80/inputs work-wp80/reports
```

Check for newer work before editing. Preserve unrelated local changes.
Read the [project plan](README.md), [analyzer contract](ANALYZER.md),
[WP8.1 engineering notes](../docs/how-it-works.md) and
[reference build](../build.sh). Keep new code, tests and documentation under
`wp80/`. Keep ROMs, extracted files, raw reports, backups and device identifiers
out of commits. Use the ignored `work-wp80/` for local artifacts.

## 1. Inventory and extract each input independently

| Input under work-wp80/inputs | Expected identity | MainOS output under work-wp80 |
|---|---|---|
| mi4.ffu | Xiaomi W10M 10586.63, hardware source | t10 |
| lumia930.ffu | RM-1045 WP8.1 8.10.14219.341, control | t81 |
| icon.ffu | RM-927 WP8.0 GDR3 exact build 8.0.10521.155, candidate donor | t80 |

- Build an inventory command that reports missing inputs individually, records
  file size and SHA-256, and checks the two known ROMs against the pinned
  [reference hashes](../README.md). Reject mismatches before extraction.
  For the Icon, record provenance and verify the exact OS build from extracted
  `SYSTEM\Versions` metadata (`SOFTWARE\CurrentVersion` is stale WinPE data
  in real firmware). A filename or Lumia Black label alone cannot establish
  GDR3. If only a Lumia 1520 GDR3 image is available, give it its own donor
  profile requiring exact build `8.0.10517.150`.
- Reuse the read-only parts of scripts/ffu2img.py, tree.py, dump.py and fatx.py
  where applicable. Follow build.sh for the two known formats. Probe the
  new donor independently. Never assume Lumia 930 offsets or partition sizes.
  Record GPT, MainOS, Data and EFIESP details. Preserve source files.
- Check extraction diagnostics, including tree.py's issue count even on exit
  code zero. Verify System32, driver directories, SYSTEM and SOFTWARE hives.
  Keep failed or stale trees out of later comparisons.
- Test missing, truncated, wrong-version and mismatched inputs, partial
  extraction and repeat runs with synthetic fixtures. Document commands and
  dependencies. Store a local manifest under work-wp80/reports.

**Exit condition:** each available tree is linked to its input hash and build.
Report which inputs remain missing or unverified. Never fill a missing donor
slot with a duplicate tree.

## 2. Establish the WP8.1 control and measure the WP8.0 differences

With all three validated trees, run the existing command:

```sh
python3 wp80/compare_drivers.py --mi4 work-wp80/t10 --wp81 work-wp80/t81 \
  --wp80 work-wp80/t80 --out work-wp80/reports/drivers.csv
```

Work through the following checks in order. With partial inputs, implement
and test the independent readers first and label unavailable evidence unknown.

1. **Inventory and ownership.** The analyzer scans .sys candidates, including
   inbox drivers. The historical 69-driver set was narrower. Use package and
   catalog evidence to identify the comparable subset. Review scripts/owner.py
   and catalog.py for assumptions before reuse. Distinguish a hash match from
   signature verification. Inventory boot DLLs and HAL extensions separately.
2. **Control.** Reconcile the documented 68 resolved drivers and qccdi8974.sys
   observation on WP8.1. Compare kernel-only imports separately from the
   analyzer's broader dependency checks. Explain discrepancies without
   hard-coding counts or suppressing exceptions.
3. **Boot dependencies.** Read SYSTEM hives offline. Identify the active
   control set, service start types, load groups, dependencies, DriverDatabase
   layout and hardware IDs. Compare ACPI devices. Prioritize storage, bus,
   interrupt, clocks and power. Check display and touch next.
4. **Framework and trust.** Determine required and available KMDF versions
   from actual files and registrations. Check catalog coverage and trust for
   each proposed package. Keep unsupported checks explicit. Preserve signature
   enforcement. Test the new readers with missing and conflicting evidence.
5. **Decision.** Write a sanitized `wp80/COMPATIBILITY.md` with build IDs,
   tool revision, reproduction commands, measured results, per-device package
   choices, unresolved dependencies and the next experiment. Distinguish
   missing symbols, unavailable providers and unexamined dependencies.
   For a blocker, evaluate a signed GDR3 package only with a hardware match.

**Exit condition:** explain every boot-critical dependency and the WP8.1
control results before assembling an image. When evidence is incomplete,
report the specific blocker and continue independent offline work.
An imports-ok row alone cannot establish bootability.

## 3. Build offline after the compatibility review

- Implement a separate WP8.0 entry point and output directory. Use native
  donor OS files and selected Mi 4 packages. Adapt registry merging to the
  actual schema. Defer optional unlock, camera and display tweaks.
- Check BCD references, GPT IDs, sizes and alignment against the target.
  Preserve Mi 4 battery provisioning byte for byte. Review every proposed
  write range, including GPT and UEFI variables. Protect bootloader, TrustZone,
  RPM, PLAT, modem, PERSIST and device-specific data.
- Validate filesystem consistency, registry, package integrity, boot files,
  both GPT copies and non-overlap. Test invalid layouts and repeat builds.
  Run WP8.1 regression checks and state which checks required unavailable ROMs.

**Deliverable:** a reproducible local build and sanitized validation report.
Stop before device writes. Do not run flash.sh for WP8.0.

## 4. Hardware work is a separate, explicitly authorized session

Before any write, confirm the exact device, verified full backup, tested
recovery path and known working restore image. Flashing can erase the phone.
Record one change per attempt, image hash, last observed stage and recovery
outcome. Follow the [hardware checklist](README.md#4-test-on-hardware-only-after-offline-review)
from loader through Start, charging and thermal checks, then peripherals and
cellular. Track untested functions separately from failures.

## End each work session

Run the full WP8.0 tests and `git diff --check`. Update this checkpoint and
the plan with completed work, exact commands, test results, blockers and the
next runnable task. Commit only reviewed project files. When authorized to
push, use the same branch and report the commit ID. Never force-push over
another agent's changes.
