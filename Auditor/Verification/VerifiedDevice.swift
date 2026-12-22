import Foundation

/// A device whose attestation passed every check that does not depend on an earlier pairing.
///
/// The signature of the message is not checked here, but in `Auditor.verify`.
///
/// Upstream: `verifyStateless`. Every pairing made by this app must use StrongBox and a
/// pairing-specific attest key, so the allowances Auditor keeps for older pairings (TEE keys and
/// chains without an attest key) are left out. README.md lists the checks that have no counterpart
/// here, and why.
struct VerifiedDevice {
    /// Upstream: `AUDITOR_APP_VARIANT_*`.
    enum AppVariant: Int, Codable { case release = 0, play = 1 }

    // Upstream: `AUDITOR_APP_MINIMUM_VERSION`, `OS_VERSION_MINIMUM` and `*_PATCH_LEVEL_MINIMUM`.
    static let minimumAppVersion = 89
    /// Android 14.0.0, two digits for each part.
    static let minimumOSVersion = 140000
    /// May 2025.
    static let minimumOSPatchLevel = 202505
    /// 5 May 2025.
    static let minimumVendorPatchLevel = 20250505
    static let minimumBootPatchLevel = 20250505

    let model: DeviceModel
    let verifiedBootKey: String
    let verifiedBootHash: String
    let osVersion: Int
    let osPatchLevel: Int
    let vendorPatchLevel: Int
    let bootPatchLevel: Int
    let appVersion: Int
    let appVariant: AppVariant

    init(chain: [Certificate], challenge: Data, isPaired: Bool, roots: [Data], now: Date) throws {
        guard chain.count >= 3, let root = chain.last else {
            throw VerificationError("certificate chain is too short")
        }
        try Self.checkSignatures(chain, isPaired: isPaired, now: now)
        guard roots.contains(root.encoded) else {
            throw VerificationError("root certificate is not a valid key attestation root")
        }

        guard let key = chain[0].attestation else { throw VerificationError("missing key attestation") }
        guard key.attestationSecurityLevel == .strongBox, key.keyMintSecurityLevel == .strongBox else {
            throw VerificationError("key is not protected by StrongBox")
        }
        // Prevents replaying an old attestation.
        guard key.challenge == challenge else {
            throw VerificationError("challenge mismatch\n\nThe scanned QR code does not answer the QR code shown by this device. Start again and scan the new code with the other device.")
        }

        guard let applicationID = key.softwareEnforced.applicationID else {
            throw VerificationError("key has no application ID")
        }
        (appVariant, appVersion) = try Self.checkApplication(applicationID)

        let hardware = key.hardwareEnforced
        guard let boot = hardware.rootOfTrust else { throw VerificationError("missing root of trust") }
        guard boot.isDeviceLocked else { throw VerificationError("device is not locked") }
        let models: [String: DeviceModel]
        switch boot.bootState {
        case .selfSigned: models = DeviceModel.grapheneOS
        case .verified: models = DeviceModel.stock
        case .unverified, .failed:
            throw VerificationError("verified boot state is not verified or self signed")
        }
        verifiedBootKey = boot.verifiedBootKey.hex
        verifiedBootHash = boot.verifiedBootHash.hex
        guard let model = models[verifiedBootKey] else {
            throw VerificationError("invalid verified boot key fingerprint: \(verifiedBootKey)")
        }
        self.model = model

        osVersion = hardware.osVersion ?? 0
        guard osVersion >= Self.minimumOSVersion else {
            throw VerificationError("OS version too old: \(osVersion)")
        }
        osPatchLevel = hardware.osPatchLevel ?? 0
        guard osPatchLevel >= Self.minimumOSPatchLevel else {
            throw VerificationError("OS patch level too old: \(osPatchLevel)")
        }
        vendorPatchLevel = hardware.vendorPatchLevel ?? 0
        guard vendorPatchLevel >= Self.minimumVendorPatchLevel else {
            throw VerificationError("Vendor patch level too old: \(vendorPatchLevel)")
        }
        bootPatchLevel = hardware.bootPatchLevel ?? 0
        guard bootPatchLevel >= Self.minimumBootPatchLevel else {
            throw VerificationError("Boot patch level too old: \(bootPatchLevel)")
        }

        try Self.checkKey(
            hardware, purposes: [AuthorizationList.purposeSign, AuthorizationList.purposeVerify], name: "key")
        guard key.attestationVersion >= model.minimumVersion else {
            throw VerificationError("attestation version \(key.attestationVersion) below \(model.minimumVersion)")
        }
        guard key.keyMintVersion >= model.minimumVersion else {
            throw VerificationError("KeyMint version \(key.keyMintVersion) below \(model.minimumVersion)")
        }

        guard let attestKey = chain[1].attestation else {
            throw VerificationError("missing per-pairing attest key")
        }
        try Self.checkAttestKey(attestKey, matches: key, boot: boot, isPaired: isPaired)

        // Otherwise a hardware-backed key could be used to sign a made-up attestation.
        guard chain.dropFirst(2).allSatisfy({ $0.attestation == nil }) else {
            throw VerificationError("only initial key and attest key should have attestation extension")
        }
    }

    /// Remotely provisioned intermediates only live for weeks. They have to be current when pairing,
    /// but not afterwards because the pairing pins them. The first certificate is new every time, so
    /// it always has to be current.
    ///
    /// Upstream: `verifyCertificateSignatures`.
    private static func checkSignatures(_ chain: [Certificate], isPaired: Bool, now: Date) throws {
        for (index, (certificate, issuer)) in zip(chain, chain.dropFirst()).enumerated() {
            if index == 0 || !isPaired { try certificate.checkValidity(at: now) }
            try certificate.checkSignature(from: issuer)
        }
        try chain[chain.count - 1].checkSignature(from: chain[chain.count - 1])
    }

    /// The verified OS vouches for which app requested the key and who signed that app.
    private static func checkApplication(_ id: ApplicationID) throws -> (AppVariant, Int) {
        guard id.packages.count == 1 else {
            throw VerificationError("invalid number of attestation packages: \(id.packages.count)")
        }
        guard !id.signatureDigests.isEmpty else {
            throw VerificationError("Auditor signing keys are missing from the attestation data.\n\nThis is known to happen after a system_server crash causes a soft reboot, which can be resolved by a full reboot of the device.")
        }
        guard id.signatureDigests.count == 1 else {
            throw VerificationError("invalid number of Auditor app signing keys: \(id.signatureDigests.count)")
        }
        let variant: AppVariant
        // SHA-256 of the certificate the app is signed with. Upstream: `AUDITOR_APP_SIGNATURE_DIGEST_*`.
        let expectedDigest: String
        switch id.packages[0].name {
        case "app.attestation.auditor":
            variant = .release
            expectedDigest = "990E04F0864B19F14F84E0E432F7A393F297AB105A22C1E1B10B442A4A62C42C"
        case "app.attestation.auditor.play":
            variant = .play
            expectedDigest = "075335BD7B54C965222B5284D2A1FDEF1198AE45EC7B09A4934287A0E3A243C7"
        default:
            throw VerificationError("invalid Auditor app package name: \(id.packages[0].name)")
        }
        guard id.signatureDigests[0].hex == expectedDigest else {
            throw VerificationError("invalid Auditor app signing key")
        }
        guard id.packages[0].version >= minimumAppVersion else {
            throw VerificationError("Auditor app is too old: \(id.packages[0].version)")
        }
        return (variant, id.packages[0].version)
    }

    private static func checkKey(_ list: AuthorizationList, purposes: Set<Int>, name: String) throws {
        guard list.purposes == purposes else { throw VerificationError("\(name) has invalid purposes") }
        guard list.origin == AuthorizationList.originGenerated else {
            throw VerificationError("\(name) not origin generated")
        }
        guard !list.allApplications else {
            throw VerificationError("expected \(name) only usable by Auditor app")
        }
    }

    private static func checkAttestKey(
        _ attestKey: KeyDescription, matches key: KeyDescription, boot: RootOfTrust, isPaired: Bool
    ) throws {
        func match(_ condition: Bool, _ name: String) throws {
            guard condition else { throw VerificationError("attest key \(name) does not match") }
        }
        let hardware = attestKey.hardwareEnforced, expected = key.hardwareEnforced
        try match(attestKey.attestationSecurityLevel == key.attestationSecurityLevel, "attestation security level")
        try match(attestKey.keyMintSecurityLevel == key.keyMintSecurityLevel, "KeyMint security level")
        guard let attestBoot = hardware.rootOfTrust else {
            throw VerificationError("attest key missing root of trust")
        }
        try match(attestBoot.isDeviceLocked == boot.isDeviceLocked, "lock state")
        try match(attestBoot.bootState == boot.bootState, "verified boot state")
        try match(attestBoot.verifiedBootKey == boot.verifiedBootKey, "verified boot key")
        try checkKey(hardware, purposes: [AuthorizationList.purposeAttestKey], name: "attest key")

        // Afterwards the attest key keeps describing the OS and app as they were when pairing.
        guard !isPaired else { return }
        try match(attestKey.challenge == key.challenge, "challenge")
        try match(attestKey.softwareEnforced.applicationID == key.softwareEnforced.applicationID, "application")
        try match(attestKey.attestationVersion == key.attestationVersion, "attestation version")
        try match(attestKey.keyMintVersion == key.keyMintVersion, "KeyMint version")
        try match(hardware.osVersion == expected.osVersion, "OS version")
        try match(hardware.osPatchLevel == expected.osPatchLevel, "OS patch level")
        try match(hardware.vendorPatchLevel == expected.vendorPatchLevel, "vendor patch level")
        try match(hardware.bootPatchLevel == expected.bootPatchLevel, "boot patch level")
        try match(attestBoot.verifiedBootHash == boot.verifiedBootHash, "verified boot hash")
    }
}

extension Data {
    var hex: String { map { String(format: "%02X", $0) }.joined() }
}
