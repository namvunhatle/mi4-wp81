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

| Part | State |
|---|---|
| Boot, first setup, Start screen, Settings | Works |
| Display at 1080x1920 | Works |
| Touch | Works in setup and menus |
| Battery | Level and charging icon show; accuracy and charging speed not checked yet |
| Wi-Fi | Works |
| Sound, camera, sensors, Bluetooth | Reported working in general use; no detailed test of each yet |
| Mobile network, calls | Not confirmed yet |
| USB data connection to a computer | Not working yet: the computer does not see the phone. Charging and EDL mode are not affected |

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
