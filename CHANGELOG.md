# Changelog

## v0.2.0 — Full HD profile and Camera Mi 4

Experimental release for the Xiaomi Mi 4 LTE 16 GB (`lte_ct`) running Windows Phone 8.1 Update 1, build 8.10.14219. The source archive contains build scripts. Supply the two ROMs described in the README. Flashing a newly built image erases the phone.

### Optional Full HD profile

Set `MI4_FHD=1` on the build command to reproduce the profile tested on the phone. It works independently of the optional `UNLOCK` setting.

```sh
MI4_FHD=1 ./build.sh path/to/mi4.FFU path/to/lumia930.ffu work-fhd
```

| Registry setting | Previous | With MI4_FHD=1 |
|---|---:|---:|
| Button vibration Duration | 1 | 25 |
| Button vibration Intensity | 99 | 50 |
| Backlight InactivityTimeout (ms) | 0 | 3000 |
| Backlight LedCount | 3 | 1 |
| Backlight LedIndexList | 0, 1, 2 | 3 |
| Display EngineD1CoreScale | 128 | Saved as BackupD1CoreScale (128) |

The first five values come from the Mi 4 donor. Renaming the Lumia display clock override lets the Qualcomm display driver select its default. Display and touch coordinates remain 1080 × 1920 with the existing UI scale and compositor PresentInterval of 1. The profile changes neither the 3D GPU clock nor the touch sampling rate.

All four modified sectors matched on readback. Both registry hives passed integrity checks and the phone reconnected over USB after reboot. Actual vibration, key lighting, touch latency, frame rate and battery life still need on-device measurements. The hardware trial used an existing installation with targeted edits. A fresh flash of this release has yet to be tested.

### Camera and launcher

- The built-in Camera uses Mi 4 capture sizes across 59 localized profiles. English and Vietnamese were applied to the test phone. The user confirmed capture and a JPEG appeared in Camera Roll.
- The build clears the Camera blacklist flag. On the existing installation the app list entry remained hidden. The optional `CameraMi4.xap` (0.2.0.1) launches the system Camera and requires interop unlock and `ID_CAP_SHELL_LAUNCH_SESSION`. The phone accepted the launch request. Opening from the app list still needs confirmation.
- Lumia Camera 5.0.2.49 needs BARC enabled on this port. Two earlier capture crashes pointed to `nokia_mft_zero.dll` at offset `0x7561`. Long-term stability remains under investigation.

CameraMi4.xap SHA-256

```text
9d49aad9ebdafc672a7ba96414acda6d1f811ea1bb50ae5041ef7ae756945edc
```
