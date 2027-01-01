# Windows Phone 8.1 on the Xiaomi Mi 4

Windows Phone 8.1 (Update 1, OS build 8.10.14219) running on a real Xiaomi Mi 4 LTE. Microsoft never released it for this phone: Xiaomi and Microsoft only shipped Windows 10 Mobile.

| Start screen | About |
|---|---|
| <img src="docs/images/start.jpg" width="420" alt="White Xiaomi Mi 4 showing the Windows Phone 8.1 Start screen with live tiles in Vietnamese"> | <img src="docs/images/about.jpg" width="420" alt="About page on the Mi 4: OS version 8.10.14219.341, SoC version 8974, resolution 1080x1920"> |
| **Settings** | **More information** |
| <img src="docs/images/settings.jpg" width="420" alt="Windows Phone 8.1 system settings list on the Mi 4"> | <img src="docs/images/more-info.jpg" width="420" alt="More information page on the Mi 4: Lumia Denim, 2 GB RAM, RM-1045"> |

*Photos of the real phone, with the interface in Vietnamese. The IMEI and MAC address are covered. The phone calls itself a Lumia 930 because the system comes from that ROM.*

This repository holds the scripts that build the image on your own Linux computer from two ROMs that you supply. It holds no ROM, driver or firmware files.

> [!WARNING]
> This is an early experiment, tested on one phone. Flashing erases everything on it. Make the full backup first; `flash.sh` refuses to flash without one.

## Status

See the [v0.2.0 changelog](CHANGELOG.md) for the Full HD settings, hardware checks and known limitations.

| Part | State |
|---|---|
| Boot, first setup, Start screen, Settings | Works |
| Display at 1080x1920 | Works |
| Built-in Camera | Saved a JPEG on the Mi 4. The optional Camera Mi 4 XAP provides a launcher. |
| Touch | Works in setup and menus |
| Battery | Level and charging icon show; accuracy and charging speed not checked yet |
| Wi-Fi | Works |
| Sound, sensors, Bluetooth | Reported working in general use; no detailed test of each yet |
| Mobile network, calls | Not confirmed yet |
| USB connection to a computer | Works: the computer sees the phone and its folders over MTP |
| Interop unlock (optional build) | USB installation and updates of XAPs worked. A locally built app with `ID_CAP_PUBLIC_FOLDER_FULL` listed files in Downloads. Other restricted capabilities remain untested. |

The Windows Phone 8.1 Store is closed, so do not expect to install Store apps.

## How it works

The Mi 4 (Snapdragon 801) and the Lumia 930 (Snapdragon 800) use the same chip family, MSM8974. The Mi 4 Windows 10 Mobile ROM still carries drivers built for the Windows 8.1 driver model. The build takes the operating system from the Lumia and the hardware support from the Mi 4.

```mermaid
flowchart LR
  L["Lumia 930 ROM<br/>Windows Phone 8.1"] -->|"system, boot files, user data"| H["Hybrid image"]
  M["Mi 4 ROM<br/>Windows 10 Mobile"] -->|"vendor drivers, driver registry,<br/>signature catalogs, battery data"| H
  H --> F["Mi 4<br/>keeps its own bootloader,<br/>modem and IMEI"]
```

What made it possible, and every change to the image: [docs/how-it-works.md](docs/how-it-works.md).

## What you need

- A Xiaomi Mi 4 LTE with 16 GB storage. The tested phone is the `lte_ct` variant and **already ran Windows 10 Mobile**. The build does not include the Windows bootloader, so a phone on Android must get Windows 10 Mobile first.
- Linux with about 25 GB free, plus 16 GB for the backup.
- `ntfs-3g`, `mtools`, `dosfstools`, Python 3, the [hivex](https://libguestfs.org/hivex.3.html) Python bindings and [qdl](https://github.com/linux-msm/qdl).
- These two ROMs, which `build.sh` checks by SHA-1:

| ROM | File | SHA-1 |
|---|---|---|
| Mi 4, Windows 10 Mobile 10586.63 | `10586.63.0115.3063.RTF.Retail.FFU` | `22a175b4e6a48edd32b70e0f8ab06ee81d78805b` |
| Lumia 930 (RM-1045), 8.10.14219.341 | `RM1045_02540.00019.15234.50006_RETAIL_prod_signed_1012_02699D_000-DE.ffu` | `0519528ec2a9757f54946858afa3d2f248a60a41` |

## Build

```sh
./build.sh path/to/mi4.FFU path/to/lumia930.ffu
```

The result is in `work/flash/`. The build needs no root access and does not touch the phone. It stops if a file, driver signature or registry entry does not check out.

Then copy `prog_emmc_firehose_8974.mbn` from the Mi 4 Windows 10 Mobile package to `work/flash/`.

### Optional: interop unlock

This variant writes the developer and interop unlock settings into the system registry, so no unlock app is needed on the phone. The settings come from two `.reg` files of [XaploadUnlocker](https://github.com/fadilfadz01/XaploadUnlocker). That project has no license file, so they are not copied here:

```sh
git clone https://github.com/fadilfadz01/XaploadUnlocker
UNLOCK="XaploadUnlocker/Xapload Unlocker/Registry" ./build.sh path/to/mi4.FFU path/to/lumia930.ffu work-unlock
```

Copy `prog_emmc_firehose_8974.mbn` to `work-unlock/flash/`, then add the folder name to the flash commands: `./flash.sh flash work-unlock`.

- The registry changes grant third-party apps access to additional capabilities. Only install apps you trust. The effect of individual signature and license settings is unconfirmed.
- Opening a `.xap` in Internet Explorer fails: the phone treats it as a company app.
- A factory reset may remove the unlock. Flash again if that happens.

### Camera on the Mi 4

The built-in Camera opened and saved a JPEG on the test phone after replacing the Lumia 930 still sizes with modes listed in the Mi 4 ROM. The build checks 59 localized profiles. English and Vietnamese were installed on the phone. Rear photos use 1280×720 or 2592×1944, front photos use 1280×720 or 640×480.

The build clears the Camera blacklist flag. On an already provisioned phone, clearing the flag alone did not restore the app list entry. The optional [Camera Mi 4 launcher](camera-launcher) opens the system camera by its task URI. It needs the interop build for `ID_CAP_SHELL_LAUNCH_SESSION`. On the test device the shell accepted the launch request. The launcher leaves the default camera selection alone.

To build the XAP with a prepared Megler WP8.1 ARM toolchain, run the following from this repository. The Megler checkout needs its local `app/Wp81Core/local.mk`, SDK overlay and import libraries.

```sh
make -C ../megler-w10m -f "$PWD/camera-launcher/camera.mk" camera
```

Install `camera-launcher/CameraMi4.xap` over USB. Lumia Camera 5.0.2.49 separately reported two access violations in `nokia_mft_zero.dll` at offset `0x7561`. The system Camera fix has only been verified with the built-in app.

Keep `HKLM\SOFTWARE\OEM\Nokia\Camera\Barc\IsEnabled` at 1. With this flag set to 0, Lumia Camera 5.0.2.49 on the Mi 4 displayed a Lumia Denim update prompt and blocked startup. Occasional crashes during capture or saving with the original setting remain under investigation.

### Experimental Full HD profile

Prefix the build command with `MI4_FHD=1` to use the Mi 4 button vibration and backlight settings. The profile renames the Lumia display clock override `EngineD1CoreScale` to `BackupD1CoreScale` so the Qualcomm display driver can use its default. Both the display and touch area stay at 1080 × 1920. Frame rate, power consumption and touch latency need on-device measurements.

## Flash

1. Charge the phone and turn it off.
2. Hold **Volume Down + Power** to enter EDL mode, then connect USB. The screen stays black, and the computer sees USB device `05c6:9008`.
3. Back up the whole phone. This took 17 minutes on the tested phone.

   ```sh
   ./flash.sh backup
   ```

4. Flash. The script reads everything back and compares it before it restarts the phone.

   ```sh
   ./flash.sh flash
   ```

To go back, enter EDL mode and run `./flash.sh restore`. The restore command has only had a dry run so far, not a run on a phone.

> [!CAUTION]
> The backup holds your personal data and the phone's IMEI. Never upload or share it.

During setup, choose custom settings, turn off automatic updates and skip the Microsoft account. Updates made for the Lumia could replace the Mi 4 drivers.

## Contributing

Test reports help most: open an issue with your Mi 4 variant and what works. Commits and pull request titles follow [Conventional Commits](https://www.conventionalcommits.org/).

## Legal

The scripts are under the [MIT license](LICENSE). Windows Phone, Lumia and Xiaomi are trademarks of their owners. This project is not affiliated with Microsoft, Nokia, Xiaomi or Qualcomm. Do not post ROM files or built images here.
