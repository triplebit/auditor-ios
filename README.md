# Auditor for iOS

Verifies a Google Pixel running GrapheneOS or the stock OS from an iPhone. The Pixel needs the
official [Auditor](https://github.com/GrapheneOS/Auditor) app, acting as the Auditee. This is an
unofficial port, not made or endorsed by GrapheneOS.

## Use

1. In this app, tap **Verify a device**.
2. In Auditor on the Pixel, tap **Auditee** and scan the QR code on the iPhone.
3. On the iPhone, tap **Scan the other device's QR code** and scan the Pixel.

The first run pairs the devices and gives a basic result. Later runs give a strong one: they prove it
is the same device and that it was not downgraded.

If something changed since the last verification, such as an OS update or USB debugging being turned
on, a strong result lists it first. These changes do not make a verification fail.

The menu lists the paired devices, with what each proved when it was last verified.

## Build

Open `Auditor.xcodeproj` in Xcode 27. Under Signing & Capabilities, choose your team and a
bundle identifier of your own. Run the tests with Product > Test.

## Differences from the Android app

The checks follow `AttestationProtocol.java` at upstream release `93` (protocol versions 6 and 7).

- Only the Auditor role exists. An iPhone cannot be verified, and there is no remote attestation.
- Only StrongBox pairings with an attest key are accepted. Upstream requires those for new pairings
  too, but still supports older ones, which this app never had.
- Auditees running a debug build of Auditor are always rejected.

As in the Android app, certificate revocation is not checked, and nothing is sent over the network.

## Updating for new devices

These come from upstream and need to be carried over when it changes them:

- `Auditor/Verification/DeviceModel.swift`: verified boot keys, from the two StrongBox tables
- `Auditor/Verification/VerifiedDevice.swift`: minimum versions and app signing keys
- `Auditor/Resources`: Google's attestation roots and the compression dictionaries

`scripts/check-upstream.py` compares all of these with the upstream release named above, and fails
if `AttestationProtocol.java` itself changed since its checks were last ported. It runs on every
pull request. Renovate opens one when upstream makes a release, so a failing check on it lists what
to carry over.

## License

Based on GrapheneOS Auditor, see `Auditor/Resources/LICENSE-GrapheneOS-Auditor.txt`.
