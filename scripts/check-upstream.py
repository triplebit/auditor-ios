#!/usr/bin/env python3
"""Fails when what this app copied from GrapheneOS Auditor differs from the upstream release
that README.md names. Needs network access."""

import hashlib
import pathlib
import re
import sys
import urllib.request

# SHA-256 of upstream's AttestationProtocol.java when its checks were last ported by hand. The
# tables and constants are compared below, but a change to the logic can only be read by a person.
PROTOCOL_SHA256 = "aa2e430e11f36836b3629228d4c90203ca9da9eb26514d7dd7761af3a37a4ef7"

PROTOCOL = "app/src/main/java/app/attestation/auditor/AttestationProtocol.java"
RESOURCES = [f"google_root_{i}.der" for i in range(5)] + ["deflate_dictionary_4.bin", "deflate_dictionary_5.bin"]
# Upstream's StrongBox tables, the only ones this app has, and upstream's name for each OS.
TABLES = {
    "grapheneOS": ("fingerprintsStrongBoxNonStock", "GrapheneOS", "os_graphene"),
    "stock": ("fingerprintsStrongBoxStock", "Stock", "os_stock"),
}
INTEGERS = {
    "PROTOCOL_VERSION": "protocolVersion",
    "PROTOCOL_VERSION_MINIMUM": "minimumProtocolVersion",
    "MAX_ENCODED_CHAIN_LENGTH": "maximumChainLength",
    "AUDITOR_APP_MINIMUM_VERSION": "minimumAppVersion",
    "OS_VERSION_MINIMUM": "minimumOSVersion",
    "OS_PATCH_LEVEL_MINIMUM": "minimumOSPatchLevel",
    "VENDOR_PATCH_LEVEL_MINIMUM": "minimumVendorPatchLevel",
    "BOOT_PATCH_LEVEL_MINIMUM": "minimumBootPatchLevel",
}
STRINGS = [
    "AUDITOR_APP_PACKAGE_NAME_RELEASE", "AUDITOR_APP_PACKAGE_NAME_PLAY",
    "AUDITOR_APP_SIGNATURE_DIGEST_RELEASE", "AUDITOR_APP_SIGNATURE_DIGEST_PLAY",
]

root = pathlib.Path(__file__).resolve().parent.parent
verification = root / "Auditor/Verification"
release = re.search(r"upstream release `(\d+)`", (root / "README.md").read_text())
if not release:
    sys.exit("README.md does not name an upstream release")
base = f"https://raw.githubusercontent.com/GrapheneOS/Auditor/{release[1]}/"


def fetch(path):
    with urllib.request.urlopen(base + path, timeout=30) as response:
        return response.read()


def only(pattern, text, what):
    """The single match of a pattern, so that a renamed constant fails instead of passing."""
    found = re.findall(pattern, text)
    if len(found) != 1:
        sys.exit(f"expected to find {what} once, found it {len(found)} times")
    return found[0]


problems = []
java_bytes = fetch(PROTOCOL)
java = java_bytes.decode()
swift = "".join(path.read_text() for path in sorted(verification.glob("*.swift")))

for name in RESOURCES:
    if fetch("app/src/main/res/raw/" + name) != (root / "Auditor/Resources" / name).read_bytes():
        problems.append(f"Auditor/Resources/{name} differs from upstream")

for theirs, ours in INTEGERS.items():
    expected = only(rf"\b{theirs} = (\d+);", java, theirs)
    actual = only(rf"static let {ours}(?:: \w+)? = (\d+)\n", swift, ours)
    if expected != actual:
        problems.append(f"{ours} is {actual}, upstream {theirs} is {expected}")

for name in STRINGS:
    value = only(rf'\b{name} =\s*"([^"]+)"', java, name)
    if f'"{value}"' not in swift:
        problems.append(f"upstream {name} ({value}) is not in the Swift sources")

for ours, (theirs, os_name, their_os) in TABLES.items():
    body = only(rf"(?s)DeviceInfo> {theirs} =(.*?)\.build\(\);", java, theirs)
    expected = {
        key: (device.removeprefix("device_").replace("_", " "), attestation, keymaster, rollback, os)
        for key, device, attestation, keymaster, rollback, os in re.findall(
            r'\.put\("([0-9A-F]{64})",\s*new DeviceInfo\(R\.string\.(\w+), (\d+), (\d+), (\w+), R\.string\.(\w+)\)\)',
            body)
    }
    if body.count(".put(") != len(expected) or not expected:
        sys.exit(f"could not read every entry of upstream {theirs}")
    actual = {
        key: (device, os, minimum)
        for key, device, os, minimum in re.findall(
            r'"([0-9A-F]{64})": DeviceModel\(name: "([^"]+)", os: "([^"]+)", minimumVersion: (\d+)\)',
            only(rf"(?s)static let {ours}: \[String: DeviceModel\] = \[(.*?)\n    \]", swift, ours))
    }
    for key in sorted(expected.keys() | actual.keys()):
        if key not in actual:
            problems.append(f"{ours} is missing {expected[key][0]} ({key})")
        elif key not in expected:
            problems.append(f"{ours} has {actual[key][0]} ({key}), which upstream {theirs} does not")
        else:
            # One minimum stands for upstream's two, and rollback resistance is not ported, so
            # upstream starting to use either has to fail here.
            device, attestation, keymaster, rollback, os = expected[key]
            if (actual[key][0].lower(), os, rollback, attestation, keymaster) != (
                    "google " + device, their_os, "false", actual[key][2], actual[key][2]) \
                    or actual[key][1] != os_name:
                problems.append(f"{ours} has {actual[key]} for {key}, upstream has {expected[key]}")

digest = hashlib.sha256(java_bytes).hexdigest()
if digest != PROTOCOL_SHA256:
    problems.append(
        f"AttestationProtocol.java changed. Read https://github.com/GrapheneOS/Auditor/commits/{release[1]}/{PROTOCOL}"
        f" and port what applies to the Auditor role, then set PROTOCOL_SHA256 to {digest}")

if problems:
    sys.exit("\n".join(["Out of step with upstream release " + release[1] + ":"] + problems))
print("In step with upstream release", release[1])
