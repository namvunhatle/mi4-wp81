# How it works

## Why the two ROMs fit together

These points were checked on the ROM files before anything was flashed:

- **Drivers.** 69 Mi 4 drivers are marked for Windows 6.3, the version of Windows Phone 8.1. 68 find every kernel function they import in the 8.1 kernel. The last one, `qccdi8974.sys`, imports from a DLL that is in neither ROM, and the Lumia's own copy does the same.
- **Driver framework.** The Mi 4 drivers need KMDF 1.11. Windows Phone 8.1 has 1.13.
- **Driver registry.** Both systems keep installed drivers in `SYSTEM\DriverDatabase`, in the same format.
- **Signatures.** Mi 4 vendor catalogs chain to *Microsoft Windows Phone Production PCA 2012*, the authority that also signs Windows Phone 8.1. No signature is changed or bypassed.
- **Boot.** The disk, EFIESP and MainOS partition ids are the same in both ROMs, so the 8.1 boot configuration works as it is.
- **ACPI.** All shared tables are identical byte for byte, except the DSDT, which describes the hardware. The phone keeps its own.

## What the build changes

| Partition | Content |
|---|---|
| GPT | MainOS grows to the Lumia size and Data moves after it. Data and DPP get the ids that Windows Phone 8.1 expects. |
| UEFI variables | Cleared, as the Windows 10 Mobile ROM does |
| EFIESP | From the Lumia, with the Mi 4 battery files |
| MainOS | From the Lumia, with the Mi 4 vendor files and a merged registry |
| Data | From the Lumia |

The bootloader (SBL1, UEFI), TrustZone, RPM, PLAT, modem and PERSIST partitions are never written.

**The Nokia USB configuration is removed.** The Lumia registry selects a USB configuration with an extra interface for Nokia Care. Its service is off in this build, and with that configuration the computer never saw the phone. After removing the `CurrentConfiguration` value from `Control\USBFN`, as in the Mi 4 ROM, USB connected on the next start.

**Battery data matters.** The UEFI reads `BATTERY.PROVISION` from EFIESP to charge the phone. The Lumia file describes a Nokia battery, so the build replaces it and stops if the copy differs.

**The interop unlock is optional.** With `UNLOCK` set, `unlock.py` changes 569 values in the `SOFTWARE` and `SYSTEM` hives. Capability rules keep their existing classes and gain the third-party class. The `Debugger` values of the original files are skipped, because they would make Silverlight apps wait for a debugger. Not every value is known to have an effect: a search of the 8.1 `System32` files found the names `DeveloperUnlockState` and `MaxUnsignedApp`, but not `EnableAppSignatureCheck` or `CI_DEVELOPERMODE`.

## Steps

```mermaid
flowchart TD
  A["Unpack both ROMs"] --> B["Find the Mi 4 vendor files<br/>by their hash in the signed catalogs"]
  B --> C["Merge the registry:<br/>remove Lumia driver packages, add Mi 4 ones"]
  C --> D["Copy vendor files and catalogs<br/>into the system partition"]
  D --> E["Swap the battery files in EFIESP"]
  E --> F["Write the partition table and flash list"]
  F --> G["Check file system, files,<br/>signatures and registry"]
```

| Script | Job |
|---|---|
| `ffu2img.py`, `dump.py`, `tree.py`, `fatx.py` | Read FFU images and partitions |
| `rntfs.py`, `extract.py`, `hv.py`, `catalog.py` | Readers for NTFS, registry hives and catalogs |
| `owner.py` | Match each Mi 4 file to its package |
| `mkreg.py`, `mkmain.py`, `mkflash.py` | Build the registry, system partition and flash image |
| `unlock.py` | Optional: add the developer and interop unlock |
| `fsdeep.py`, `cmpfiles.py`, `regcheck.py` | Check the result |

## Known gaps

- New files get an "Everyone: full control" permission, because ntfs-3g could not read the permission table of these volumes. Replaced files keep their original permission.
- The IMS (VoLTE), RCS and Xiaomi vibrate-key services of the Mi 4 ROM are left out.
- The unlock is not written to `Windows\Packages\RegistryFiles`, so a factory reset may remove it.
- Nokia services that depend on Nokia hardware are removed or turned off.
