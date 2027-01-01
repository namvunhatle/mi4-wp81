# Windows Phone 8.0 GDR3 on Xiaomi Mi 4 LTE

**[Start with the agent handoff](HANDOFF.md).** The next decision is whether
the Mi 4 boot drivers can run on a native WP8.0 kernel. No WP8.0 image exists yet.
The root build and flash scripts still target [WP8.1](../README.md).

Work on `port/wp80-gdr3` from WP8.1 baseline `791af83`. Target the same 16 GB
`lte_ct` phone with Mi 4 Windows firmware as the original experiment.
Keep the WP8.0 kernel, loader and userland together. A WP8.1 kernel with an
older shell would be a different project.

**Implementation status — offline tools only.** The input inventory/extraction
workflow is implemented and documented in [WORKFLOW.md](WORKFLOW.md). The phase
2 import comparison is implemented in `compare_drivers.py`, with usage,
column semantics and limitations in [ANALYZER.md](ANALYZER.md). The offline
ownership/registry/boot-dependency/KMDF/catalog/ACPI evidence readers are
documented in [EVIDENCE.md](EVIDENCE.md), and the sanitized decision record is
[COMPATIBILITY.md](COMPATIBILITY.md) (currently blocked: no complete validated
real FFU input set is present in this checkout; real metadata probes are
recorded there). All tooling currently covers synthetic fixtures; real-firmware
tree extraction, compatibility validation and signature trust verification
remain open.

## 1. Identify the inputs

Use the ignored `work-wp80/` directory at the repository root. From a fresh checkout
run `mkdir -p work-wp80/inputs work-wp80/reports`. Keep firmware, extracted files,
device backups and raw logs out of Git. The inventory and extraction workflow
is documented in [WORKFLOW.md](WORKFLOW.md) (`work-wp80/inputs` is currently
empty, so the real-input checkboxes below remain open).

- [x] Implement read-only inventory/extraction workflow with synthetic tests in `f2e02a2`.

| Input in work-wp80/inputs | Purpose | Acceptance check |
|---|---|---|
| mi4.ffu | Mi 4 hardware packages and firmware reference | W10M 10586.63, match the root README hash, reference disk size 10737418240 |
| lumia930.ffu | Known working OS for comparison | WP8.1 8.10.14219.341, match the root README hash |
| icon.ffu | Preferred OS donor, Lumia Icon RM-927 | Exact GDR3 Update 3 build 8.0.10521.155 from `SYSTEM\Versions`; reject 8.1 or other 8.0 builds |

- [ ] Record original filenames, product codes, SHA-256 hashes and OS builds.
- [ ] If an original Icon image is unavailable, evaluate an early
      [Lumia 1520 GDR3 image](https://blogs.windows.com/devices/2013/11/01/15-reasons-youll-love-the-nokia-lumia-1520/)
      as a separate donor with exact build `8.0.10517.150`. Never assume
      identical board devices.
- [ ] Test the existing FFU readers on each input. Inventory GPT entries, EFIESP,
      MainOS and Data. Review extraction issues even when tree.py exits successfully.

[Update 3 added Snapdragon 800 and 1080p support](https://blogs.windows.com/windowsexperience/2013/10/14/announcing-our-third-windows-phone-8-update-plus-a-new-developer-preview-program/).
This establishes a candidate platform. Mi 4 driver compatibility remains unknown.

## 2. Decide whether a native boot is plausible

- [x] Implement the read-only import comparison and synthetic tests in `e883f1c`.
- [x] Implement offline ownership/control/boot-dependency/KMDF/catalog/ACPI
      evidence readers and synthetic tests in `9b22cb8`.
- [ ] Validate the three extracted MainOS trees and run the [analyzer](ANALYZER.md).
      It writes one row per driver to `work-wp80/reports/drivers.csv` with these fields.

```
driver,package,hardware_id,start_type,provider,missing_wp81,missing_wp80,kmdf_required,catalog,status,notes
```

- [ ] Reproduce the [WP8.1 findings](../docs/how-it-works.md) first. Account for
      all 69 drivers and investigate the known qccdi8974.sys exception separately.
      Explain any disagreement before interpreting WP8.0 results.
- [ ] Resolve imports against the actual donor providers, including ordinals and
      forwarded exports. Mark unparsed dependencies unknown. Check actual KMDF
      versions, hardware IDs, service dependencies and catalog coverage separately.
- [ ] Compare ACPI devices, SYSTEM driver registration and boot service order.
      Check storage, interrupt, bus, clock and power dependencies first.
- [ ] For each blocker, look for a matching signed GDR3 package and document
      the hardware match. Do not assume a shared SoC guarantees a match.

**Decision** — commit a sanitized summary listing viable packages, blockers and
unknowns. Stop before image assembly if a boot-critical dependency is unresolved.
Passing static checks alone cannot establish that a driver works on hardware.
The evidence readers and reproduction commands are in
[EVIDENCE.md](EVIDENCE.md); the current sanitized decision record is
[COMPATIBILITY.md](COMPATIBILITY.md) and is blocked pending real inputs.
Phase 3 offline guard tooling (separate preflight entry point, GPT/write-range
guard and battery provisioning byte check) is documented in
[BUILD_GUARDS.md](BUILD_GUARDS.md); real image assembly remains blocked.

## 3. Assemble and validate offline

- [x] Add separate WP8.0 preflight/guard tooling with its own output directory
      and synthetic tests ([BUILD_GUARDS.md](BUILD_GUARDS.md)) in `cbabac8`;
      image assembly itself remains blocked pending validated real trees.
- [ ] Complete the separate WP8.0 build entry point once verified inputs and
      compatibility evidence exist; leave WP8.1 hash checks/default build intact.
- [ ] Review mkreg.py and mkmain.py against the donor's actual registry layout
      and package ownership. Merge only selected packages with their catalogs.
      Defer camera profiles, optional unlock settings and other WP8.1 tweaks.
- [ ] Compare BCD references, partition IDs and sizes before adapting mkflash.py.
      Its current sector constants and Data/DPP IDs are specific to the 8.1 build.
- [ ] Preserve Mi 4 board firmware and battery provisioning. Verify the battery
      file byte for byte. Check both GPTs, filesystem integrity, registry entries,
      driver files, trust requirements and every proposed write range.
- [ ] Reject writes to bootloader, TrustZone, RPM, PLAT, modem, PERSIST or
      device-specific calibration data. Review any GPT or UEFI variable changes
      separately. Recheck the original WP8.1 build for regressions.

## 4. Test on hardware only after offline review

- [ ] Confirm a verified full-device backup, a tested recovery path and a known
      working image for this phone. Flashing can erase the entire device.
- [ ] Record the image hash, last observed boot stage and recovery outcome per
      attempt. Change one variable at a time.
- [ ] Check loader → kernel → MainOS mount → display → setup → touch → Start.
- [ ] Validate battery reporting, charging and thermal behavior before extended
      testing. Then test USB/MTP, Wi-Fi, audio, sensors, Bluetooth, camera and calls.
      Record untested features explicitly, including cellular service, which was
      unconfirmed on the WP8.1 baseline.
