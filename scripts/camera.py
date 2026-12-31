"""Keep WP8.1 localized controls and use still sizes listed by the Mi 4 ROM."""
from pathlib import Path
import xml.etree.ElementTree as ET

SETTINGS = Path("programs/photos/oem/settings")


def profiles():
    source = ET.parse(Path("t10") / SETTINGS / "en-us/camerasettings.xml")
    supported = {
        (cfg.get("Mode"), cfg.get("Sensor")):
            {item.get("Size") for item in cfg.iter("Value") if item.get("Size")}
        for cfg in source.findall("Configuration")
    }
    result = {}
    for file in (Path("t81") / SETTINGS).glob("*/camerasettings.xml"):
        data = file.read_bytes()
        for old, new in [(b"3072,1728", b"1280,720"), (b"2592,1456", b"1280,720"),
                         (b"2592,1936", b"2592,1944"), (b"1280,960", b"640,480")]:
            token = b'Size="' + old + b'"'
            replacement = b'Size="' + new + b'"'
            data = data.replace(token, replacement.ljust(len(token)))
        for cfg in ET.fromstring(data).findall("Configuration"):
            sizes = {v.get("Size") for v in cfg.iter("Value") if v.get("Size")}
            if not sizes or not sizes <= supported[cfg.get("Mode"), cfg.get("Sensor")]:
                raise ValueError(f"Unsupported camera sizes in {file}")
        result["/" + file.relative_to("t81").as_posix()] = data
    if len(result) != 59:
        raise ValueError(f"Expected 59 Lumia 930 camera profiles, found {len(result)}")
    return result
