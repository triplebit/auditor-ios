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
- The result lists what changed since the last verification, and the menu lists the paired devices.
  To do so, a pairing also records the settings that the OS reported.
- A USB-C port mode that this app does not know is shown as unknown. The Android app shows no result.
- Certificates and attestations are read by a small strict parser in this repository. It only supports
  the signature algorithms and curves that Google uses, and rejects key purposes it does not know. It
  does not look at fields that no check uses, and accepts any integer that is encoded as an ENUMERATED.
- QR codes that are too short for an attestation are skipped instead of rejected.
- An answer is rejected if the pairings were cleared after the challenge was made.
- The challenge is lost when the app is closed. If the Pixel had already scanned it for a first
  pairing, clear the Auditee pairings on the Pixel and start again.

As in the Android app, certificate revocation is not checked. Unlike the Android app, which can submit
samples and attestations to a server, this app sends nothing over the network. The links in its menu
open in the browser.

## Auditing the source

There are no third-party packages and no build scripts. Everything that decides whether a device passes
is in `Auditor/Verification`. To compare it with upstream, start from these:

| In the Android app | Here |
| --- | --- |
| `getChallengeMessage`, `getChallengeIndex` | `Auditor.challengeMessage` |
| `verifySerialized`, `decodeChain` | `AttestationMessage.init`, `OSState.init` |
| `verify`: pairing, pinning, downgrades | `Auditor.verify`, `Auditor.check` |
| `verifySignature` | `Auditor.checkSignature` |
| `verifyStateless` | `VerifiedDevice.init` and the functions it calls |
| `verifyCertificateSignatures` | `VerifiedDevice.checkSignatures` |
| `verify`: result text, `appendVerifiedInformation` | `Report` |
| `clearAuditor` | `Auditor.clearPairings` |
| `attestation` package | `KeyDescription.swift` |
| Android's certificate parser, Bouncy Castle | `Certificate`, `DERReader` |
| `createQrCode`, `QRCodeImageAnalyzer` | `QRCode`, `ScannerView` |

Some names differ: `hasPersistentKey` is `claimsPairing` until the pairing is found and `isPaired` after
that, `teeEnforced` is `hardwareEnforced`, and `keymaster` is `keyMint`.

These upstream checks have no counterpart here:

- Rollback resistance: upstream's tables do not require it for any device in StrongBox.
- Pinned security level: always StrongBox here.
- Certificate chains that grew from 4 to 5 since pairing: only for pairings without an attest key.
- Missing boot hash: `RootOfTrust.init` already rejects an attestation without one.

`python3 scripts/check-upstream.py` downloads the upstream release named above and compares Google's
roots, the compression dictionaries, the verified boot keys, the minimum versions and the app signing
keys with the copies here.

The app is built with Apple's
[Enhanced Security](https://developer.apple.com/documentation/xcode/enabling-enhanced-security-for-your-app)
protections, listed in `Auditor/Auditor.entitlements`. They include Memory Integrity Enforcement on devices
that support it.

## Updating for new devices

These come from upstream and need to be carried over when it changes them:

- `Auditor/Verification/DeviceModel.swift`: verified boot keys, from the two StrongBox tables
- `Auditor/Verification/VerifiedDevice.swift`: minimum versions and app signing keys
- `Auditor/Resources`: Google's attestation roots and the compression dictionaries

`scripts/check-upstream.py` compares all of these, and the protocol versions, with the upstream release named above, and fails
if `AttestationProtocol.java` itself changed since its checks were last ported. It runs on every
pull request. Renovate opens one when upstream makes a release, so a failing check on it lists what
to carry over.

The script cannot compare the message layout and flags in `AttestationMessage.swift`, the attestation
fields in `KeyDescription.swift`, or the settings and wording in `Report.swift`. It also does not notice
changes to upstream files other than `AttestationProtocol.java`, such as `strings.xml` and the
`attestation` package.

## License

Based on GrapheneOS Auditor, see `Auditor/Resources/LICENSE-GrapheneOS-Auditor.txt`.
