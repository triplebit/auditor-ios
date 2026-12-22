import CryptoKit
import Foundation

/// Verifies attestations from the Android Auditor app and remembers the devices it paired with.
struct Auditor {
    /// Protocol version (1 byte), challenge index (32 bytes), random challenge (32 bytes).
    static let challengeMessageLength = 1 + 32 + 32

    private struct Store: Codable {
        /// Tells the Auditee which of its pairings belongs to this Auditor.
        var challengeIndex = Auditor.randomToken()
        /// Keyed by the fingerprint of the pairing's persistent key.
        var pairings: [String: Pairing] = [:]
    }

    /// What the first verification pinned. Versions only ever move up.
    private struct Pairing: Codable {
        let certificates: [Data]
        let verifiedBootKey: String
        let appVariant: VerifiedDevice.AppVariant
        let firstVerified: Date
        var lastVerified: Date
        var osVersion: Int
        var osPatchLevel: Int
        var vendorPatchLevel: Int
        var bootPatchLevel: Int
        var appVersion: Int
        /// Only kept to show what changed. Missing from pairings made before this was recorded.
        var osState: OSState?

        var stateRows: [Report.Row]? {
            osState.map {
                Report.stateRows(
                    osVersion: osVersion, osPatchLevel: osPatchLevel, vendorPatchLevel: vendorPatchLevel,
                    bootPatchLevel: bootPatchLevel, appVersion: appVersion, appVariant: appVariant,
                    hasPogoPins: DeviceModel.withBootKey(verifiedBootKey)?.hasPogoPins ?? false, osState: $0)
            }
        }
    }

    let storeURL: URL
    let roots: [Data]

    static func live() throws -> Auditor {
        Auditor(
            storeURL: URL.applicationSupportDirectory.appending(path: "pairings.json"),
            roots: try AttestationMessage.googleRoots())
    }

    /// The bytes to show the Auditee. Make a new one for every verification.
    ///
    /// Upstream: `getChallengeMessage`.
    func challengeMessage() throws -> Data {
        let store = try load()
        try save(store)
        return Data([AttestationMessage.protocolVersion]) + store.challengeIndex + Self.randomToken()
    }

    /// Whether scanned bytes are another Auditor's challenge instead of an Auditee's answer.
    static func isChallengeMessage(_ data: Data) -> Bool {
        // Text of the same length, like a link on a sticker, does not start with a control character.
        data.count == challengeMessageLength && data.first! < 0x20
    }

    /// Verifies the Auditee's answer to `challengeMessage`, then records or updates the pairing.
    /// Nothing is recorded unless every check passes.
    ///
    /// Upstream: `verify`.
    func verify(_ message: Data, challengeMessage: Data, now: Date = .now) throws -> Report {
        let message = try AttestationMessage(message)
        guard let first = message.chain.first else { throw VerificationError("empty certificate chain") }
        // The fingerprint names the pairing's persistent key, which signs every message. The first
        // certificate is for that key when pairing, and for a fresh key afterwards. The message alone
        // decides which of the two it claims to be, so a claimed pairing has to be on record here and
        // `check` has to prove it.
        let claimsPairing = Data(SHA256.hash(data: first.encoded)) != message.fingerprint
        let identity = message.fingerprint.hex

        var store = try load()
        guard store.challengeIndex == challengeMessage.dropFirst().prefix(32) else {
            throw VerificationError("The Auditor pairings were cleared during this verification. Start again.")
        }
        let pairing = claimsPairing ? store.pairings[identity] : nil
        if claimsPairing && pairing == nil {
            throw VerificationError("Pairing data for this Auditee is missing. Cannot perform paired attestation.\n\nEither the initial pairing was incomplete or the device is compromised.\n\nIf the initial pairing was simply not completed, clear the pairing data on either the Auditee or the Auditor via the menu and try again.")
        }

        let device = try VerifiedDevice(
            chain: message.chain, challenge: challengeMessage.suffix(32), isPaired: pairing != nil, roots: roots, now: now)

        if let pairing {
            try Self.check(message, device, against: pairing)
            var updated = pairing
            updated.osVersion = device.osVersion
            updated.osPatchLevel = device.osPatchLevel
            updated.vendorPatchLevel = device.vendorPatchLevel
            updated.bootPatchLevel = device.bootPatchLevel
            updated.appVersion = device.appVersion
            updated.osState = message.osState
            updated.lastVerified = now
            store.pairings[identity] = updated
        } else {
            try Self.checkSignature(of: message, from: first)
            store.pairings[identity] = Pairing(
                certificates: message.chain.map(\.encoded), verifiedBootKey: device.verifiedBootKey,
                appVariant: device.appVariant, firstVerified: now, lastVerified: now,
                osVersion: device.osVersion, osPatchLevel: device.osPatchLevel,
                vendorPatchLevel: device.vendorPatchLevel, bootPatchLevel: device.bootPatchLevel,
                appVersion: device.appVersion, osState: message.osState)
        }
        try save(store)

        // Like upstream, the history shows the pairing as it was before this verification.
        return Report(
            identity: identity, device: device, osState: message.osState,
            history: pairing.map { ($0.firstVerified, $0.lastVerified, $0.stateRows) })
    }

    /// The pairings, most recently verified first.
    func pairedDevices() throws -> [PairedDevice] {
        try load().pairings.sorted { $0.value.lastVerified > $1.value.lastVerified }.map { identity, pairing in
            let model = DeviceModel.withBootKey(pairing.verifiedBootKey)
            return PairedDevice(id: identity, name: model?.name ?? "Unknown device", rows: [
                Report.Row(label: "OS", value: model?.os ?? "Unknown"),
                Report.Row(label: "OS version", value: Report.osVersionText(pairing.osVersion)),
                Report.Row(label: "OS patch level", value: Report.patchLevel(pairing.osPatchLevel)),
                Report.Row(label: "First verified", value: Report.dateText(pairing.firstVerified)),
                Report.Row(label: "Last verified", value: Report.dateText(pairing.lastVerified)),
                Report.Row(label: "Pairing identity", value: Report.identityText(identity)),
            ])
        }
    }

    /// Upstream: `clearAuditor`.
    func clearPairings() throws {
        do {
            try FileManager.default.removeItem(at: storeURL)
        } catch CocoaError.fileNoSuchFile {}
    }

    /// Proves that the message comes from the paired device, and that it was not downgraded.
    private static func check(
        _ message: AttestationMessage, _ device: VerifiedDevice, against pairing: Pairing
    ) throws {
        guard message.chain.count == pairing.certificates.count else {
            throw VerificationError("certificate chain length mismatch")
        }
        guard message.chain.dropFirst().map(\.encoded) == Array(pairing.certificates.dropFirst()) else {
            throw VerificationError("certificate chain mismatch")
        }
        let persistentCertificate = try Certificate(pairing.certificates[0])
        guard Data(SHA256.hash(data: persistentCertificate.encoded)) == message.fingerprint else {
            throw VerificationError("corrupt Auditor pinning data")
        }
        try checkSignature(of: message, from: persistentCertificate)
        guard device.verifiedBootKey == pairing.verifiedBootKey else {
            throw VerificationError("pinned verified boot key mismatch")
        }
        guard device.osVersion >= pairing.osVersion else {
            throw VerificationError("OS version downgrade detected")
        }
        guard device.osPatchLevel >= pairing.osPatchLevel else {
            throw VerificationError("OS patch level downgrade detected")
        }
        guard device.vendorPatchLevel >= pairing.vendorPatchLevel else {
            throw VerificationError("Vendor patch level downgrade detected")
        }
        guard device.bootPatchLevel >= pairing.bootPatchLevel else {
            throw VerificationError("Boot patch level downgrade detected")
        }
        guard device.appVersion >= pairing.appVersion else {
            throw VerificationError("App version downgraded")
        }
        guard device.appVariant == pairing.appVariant else {
            throw VerificationError("App variant mismatch")
        }
    }

    private static func checkSignature(of message: AttestationMessage, from certificate: Certificate) throws {
        guard SecKeyVerifySignature(
            certificate.publicKey, .ecdsaSignatureMessageX962SHA256,
            message.signedPart as CFData, message.signature as CFData, nil)
        else { throw VerificationError("signature verification failed") }
    }

    /// Swift's default generator is cryptographically secure on Apple platforms.
    private static func randomToken() -> Data {
        Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
    }

    private func load() throws -> Store {
        let data: Data
        do {
            data = try Data(contentsOf: storeURL)
        } catch CocoaError.fileReadNoSuchFile {
            return Store()
        }
        do {
            return try JSONDecoder().decode(Store.self, from: data)
        } catch {
            throw VerificationError("Pairing data on this device is damaged. Clear the Auditor pairings from the menu to start over.")
        }
    }

    private func save(_ store: Store) throws {
        try FileManager.default.createDirectory(
            at: storeURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(store).write(to: storeURL, options: [.atomic, .completeFileProtection])
        // Like the Android app, keep pairings on this device only.
        var url = storeURL
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
    }
}
