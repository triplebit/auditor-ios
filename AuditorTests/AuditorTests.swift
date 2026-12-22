import CoreImage
import CryptoKit
import Foundation
import Testing
@testable import Auditor

/// Certificates that upstream collected from real devices: `samples/4/0_cert-*.der.x509` (Pixel 7a) and
/// `samples/5/0_cert_*.der` (Pixel 9) in its repository.
struct RealDeviceTests {
    private final class BundleToken {}

    private func chain(_ name: String, count: Int, root: Int) throws -> [Certificate] {
        let files = try (0..<count).map {
            try Data(contentsOf: #require(Bundle(for: BundleToken.self).url(forResource: "\(name)_cert_\($0)", withExtension: "der")))
        }
        return try (files + [AttestationMessage.googleRoots()[root]]).map(Certificate.init)
    }

    /// The root that signed the last certificate, found the way a verifier would not need to.
    private func chain(_ name: String, count: Int) throws -> [Certificate] {
        for root in 0...3 {
            let chain = try chain(name, count: count, root: root)
            if (try? chain[count - 1].checkSignature(from: chain[count])) != nil { return chain }
        }
        throw VerificationError("no root matches")
    }

    private func verify(_ chain: [Certificate], isPaired: Bool = false, on date: String) throws -> VerifiedDevice {
        try VerifiedDevice(
            chain: chain, challenge: #require(chain[0].attestation).challenge, isPaired: isPaired,
            roots: AttestationMessage.googleRoots(), now: Date(date, strategy: .iso8601))
    }

    @Test func acceptsPixel9RunningGrapheneOS() throws {
        let chain = try chain("pixel9", count: 5)
        let device = try verify(chain, on: "2025-11-10T00:00:00Z")
        #expect(device.model.name == "Google Pixel 9")
        #expect(device.model.os == "GrapheneOS")
        #expect(device.osVersion == 160000)
        #expect(device.osPatchLevel == 202511)
        #expect(device.vendorPatchLevel == 20251101)
        #expect(device.appVersion == 90)
        #expect(device.appVariant == .release)
        #expect(device.verifiedBootHash == "083FDB5418AC8FD7738176DAC21FF7EA0E73C868A6497E14383CF3E5AE340B56")
    }

    /// No fixture chain leads to the newest root, the only one with a P-384 key.
    @Test func everyRootIsSelfSigned() throws {
        let roots = try AttestationMessage.googleRoots().map(Certificate.init)
        #expect(roots.count == 5)
        for root in roots { try root.checkSignature(from: root) }
    }

    @Test func intermediatesMayOnlyExpireAfterPairing() throws {
        let chain = try chain("pixel9", count: 5)
        #expect(throws: VerificationError.self) { try verify(chain, on: "2026-06-01T00:00:00Z") }
        #expect(throws: Never.self) { try verify(chain, isPaired: true, on: "2026-06-01T00:00:00Z") }
    }

    @Test func rejectsPixel7aWithOldAuditor() throws {
        #expect(throws: VerificationError("Auditor app is too old: 73")) {
            try verify(chain("pixel7a", count: 4), on: "2023-06-28T00:00:00Z")
        }
    }

    /// The largest realistic message has to survive compression, QR encoding and scanning.
    @Test func realChainFitsInQRCode() throws {
        let chain = try chain("pixel9", count: 5)
        let encoded = chain.map { FakeAuditee.bigEndian(UInt16($0.encoded.count)) + $0.encoded }.reduce(Data(), +)
        let compressed = try FakeAuditee.compress(encoded, dictionary: AttestationMessage.dictionary(version: 7))
        let message = Data([7]) + FakeAuditee.bigEndian(UInt16(compressed.count)) + compressed + Data(count: 32 + 11 + 72)
        #expect(message.count <= 2953)
        #expect(try AttestationMessage(message).chain.map(\.encoded) == chain.map(\.encoded))
    }
}

struct ProtocolTests {
    let auditor: Auditor
    var auditee = FakeAuditee()
    let now = FakeAuditee.now

    init() {
        auditor = Auditor(
            storeURL: URL.temporaryDirectory.appending(path: UUID().uuidString).appending(path: "pairings.json"),
            roots: [auditee.root])
    }

    @discardableResult
    private mutating func run(
        attestKey: FakeAuditee.Attestation? = nil, signWith signer: P256.Signing.PrivateKey? = nil, at date: Date? = nil,
        editChain: (inout [Data]) -> Void = { _ in }
    ) throws -> Report {
        let challenge = try auditor.challengeMessage()
        let message = try auditee.respond(
            to: challenge, attestKeyAttestation: attestKey, signWith: signer, editChain: editChain)
        return try auditor.verify(message, challengeMessage: challenge, now: date ?? now)
    }

    private func value(_ label: String, in report: Report) -> String? {
        report.sections.flatMap(\.rows).first { $0.label == label }?.value
    }

    private mutating func expectFailure(
        _ message: String, attestKey: FakeAuditee.Attestation? = nil, signWith signer: P256.Signing.PrivateKey? = nil,
        at date: Date? = nil, editChain: (inout [Data]) -> Void = { _ in },
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        do {
            try run(attestKey: attestKey, signWith: signer, at: date, editChain: editChain)
            Issue.record("accepted, expected: \(message)", sourceLocation: sourceLocation)
        } catch {
            #expect(error.localizedDescription.contains(message), "\(error)", sourceLocation: sourceLocation)
        }
    }

    @Test mutating func pairsThenVerifiesStrongly() throws {
        let first = try run()
        #expect(!first.isStrong)
        #expect(first.sections.count == 2)
        #expect(value("Pinned device", in: first) == "Google Pixel 9")
        #expect(value("Pinned OS", in: first) == "GrapheneOS (unmodified official release)")
        #expect(value("Pinned OS version", in: first) == "16.0.0")
        #expect(value("Pinned OS patch level", in: first) == "2025-11")
        #expect(value("Pinned vendor patch level", in: first) == "2025-11-05")
        #expect(value("Pinned Auditor app version", in: first) == "90")
        #expect(value("User profile secure", in: first) == "yes")
        #expect(value("Android Debug Bridge enabled", in: first) == "no")
        #expect(value("Auto reboot timeout", in: first)?.contains("18") == true)
        #expect(value("USB-C port security mode", in: first) == "Charging-only when locked, except before first unlock")
        #expect(value("User count", in: first) == "2")
        #expect(value("OEM unlocking allowed", in: first) == "no")

        // An update moves the pins up. Intermediates may expire once paired.
        let old = auditee.attestation
        auditee.attestation.osVersion = 160100
        auditee.attestation.osPatchLevel = 202512
        auditee.attestation.vendorPatchLevel = 20251205
        auditee.attestation.bootPatchLevel = 20251205
        auditee.attestation.appVersion = 91
        let updated = auditee.attestation
        let second = try run(at: now + 86400)
        #expect(second.isStrong)
        #expect(second.sections.count == 3)
        #expect(value("Pinned OS patch level", in: second) == "2025-12")
        #expect(value("Pairing identity (hash of pinned hardware-backed key)", in: second)
            == value("Pairing identity (hash of pinned hardware-backed key)", in: first))

        let downgrades: [(String, (inout FakeAuditee.Attestation) -> Void)] = [
            ("OS version downgrade detected", { $0.osVersion = old.osVersion }),
            ("OS patch level downgrade detected", { $0.osPatchLevel = old.osPatchLevel }),
            ("Vendor patch level downgrade detected", { $0.vendorPatchLevel = old.vendorPatchLevel }),
            ("Boot patch level downgrade detected", { $0.bootPatchLevel = old.bootPatchLevel }),
            ("App version downgraded", { $0.appVersion = old.appVersion }),
        ]
        for (message, downgrade) in downgrades {
            auditee.attestation = updated
            downgrade(&auditee.attestation)
            expectFailure(message)
        }
    }

    @Test mutating func acceptsStockOSOnlyWithItsOwnBootState() throws {
        auditee.attestation.bootKey = "ACB5A4DD184E2C44CFA6A53D2D5C5E8674C9498A59F8AE8019942AC1FCEB1E6C" // Pixel 9
        expectFailure("invalid verified boot key")
        auditee = auditee.unpaired()
        auditee.attestation.bootState = 0
        #expect(value("Pinned OS", in: try run()) == "Stock (unmodified official release)")
    }

    @Test mutating func rejectsAnswerAfterPairingsWereCleared() throws {
        let challenge = try auditor.challengeMessage()
        try auditor.clearPairings()
        #expect(throws: VerificationError.self) {
            try auditor.verify(auditee.respond(to: challenge), challengeMessage: challenge, now: now)
        }
    }

    @Test mutating func protocolVersion6UsesTheOlderDictionary() throws {
        auditee.protocolVersion = 6
        #expect(try !run().isStrong)
    }

    @Test mutating func rejectsMessagesItCannotInterpret() {
        // The dictionary for version 7 is also used for later ones.
        auditee.protocolVersion = 8
        expectFailure("invalid protocol version: 8")
        auditee.protocolVersion = 5
        expectFailure("Auditee protocol version too old: 5")
        auditee.protocolVersion = 7
        auditee.flags |= 1 << 7 // an administrator that is not a system app, but no administrator
        expectFailure("invalid device administrator state")
    }

    @Test mutating func challengeMessageMatchesWhatAndroidExpects() throws {
        let first = try auditor.challengeMessage(), second = try auditor.challengeMessage()
        #expect(first.count == 65)
        #expect(first[0] == 7)
        #expect(first[1..<33] == second[1..<33])
        #expect(first[33...] != second[33...])
        try auditor.clearPairings()
        #expect(try auditor.challengeMessage()[1..<33] != first[1..<33])
    }

    @Test mutating func rejectsReplayedMessage() throws {
        let challenge = try auditor.challengeMessage()
        let message = try auditee.respond(to: challenge)
        #expect(throws: VerificationError.self) {
            try auditor.verify(message, challengeMessage: auditor.challengeMessage(), now: now)
        }
    }

    @Test mutating func rejectsAnyAlteredOrTruncatedMessage() throws {
        let challenge = try auditor.challengeMessage()
        let message = try auditee.respond(to: challenge)
        for index in stride(from: 0, to: message.count, by: 7) {
            var altered = message
            altered[index] ^= 0x10
            #expect(throws: (any Error).self, "byte \(index)") {
                try auditor.verify(altered, challengeMessage: challenge, now: now)
            }
            #expect(throws: (any Error).self, "length \(index)") {
                try auditor.verify(message.prefix(index), challengeMessage: challenge, now: now)
            }
        }
        #expect(throws: Never.self) { try auditor.verify(message, challengeMessage: challenge, now: now) }
    }

    @Test mutating func rejectsUntrustedDeviceState() {
        func edit(_ change: (inout FakeAuditee.Attestation) -> Void) -> FakeAuditee.Attestation {
            var attestation = FakeAuditee.Attestation()
            change(&attestation)
            return attestation
        }
        let cases: [(String, FakeAuditee.Attestation)] = [
            ("not protected by StrongBox", edit { $0.securityLevel = 1; $0.keyMintSecurityLevel = 1 }),
            ("not protected by StrongBox", edit { $0.securityLevel = 0 }),
            ("not protected by StrongBox", edit { $0.keyMintSecurityLevel = 0 }),
            ("challenge mismatch", edit { $0.challenge = Data(count: 32) }),
            ("package name", edit { $0.package = "app.attestation.auditor.debug" }),
            ("signing key", edit { $0.signer = String(repeating: "AB", count: 32) }),
            ("signing key", edit { $0.package = "app.attestation.auditor.play" }),
            ("full reboot", edit { $0.signer = "" }),
            ("invalid number of attestation packages: 2", edit { $0.packageCount = 2 }),
            ("invalid number of Auditor app signing keys: 2", edit { $0.signerCount = 2 }),
            ("invalid security level", edit { $0.securityLevel = 3 }),
            ("Auditor app is too old", edit { $0.appVersion = 88 }),
            ("not locked", edit { $0.isLocked = false }),
            ("verified boot state", edit { $0.bootState = 2 }),
            ("verified boot state", edit { $0.bootState = 3 }),
            ("invalid verified boot state", edit { $0.bootState = 4 }),
            // A GrapheneOS key must not pass as a stock device.
            ("invalid verified boot key", edit { $0.bootState = 0 }),
            ("invalid verified boot key", edit { $0.bootKey = String(repeating: "00", count: 32) }),
            ("OS version too old", edit { $0.osVersion = 130000 }),
            ("OS patch level too old", edit { $0.osPatchLevel = 202504 }),
            ("Vendor patch level too old", edit { $0.vendorPatchLevel = 20250405 }),
            ("Boot patch level too old", edit { $0.bootPatchLevel = 20250405 }),
            ("invalid purposes", edit { $0.purposes = [2] }),
            ("invalid purposes", edit { $0.purposes = [2, 3, 7] }),
            ("not origin generated", edit { $0.origin = 1 }),
            ("only usable by Auditor app", edit { $0.allApplications = true }),
            ("attestation version 200 below 300", edit { $0.version = 200 }),
            ("KeyMint version 200 below 300", edit { $0.keyMintVersion = 200 }),
        ]
        for (message, attestation) in cases {
            auditee = FakeAuditee()
            auditee.attestation = attestation
            let auditor = Auditor(storeURL: auditor.storeURL, roots: [auditee.root])
            do {
                let challenge = try auditor.challengeMessage()
                _ = try auditor.verify(auditee.respond(to: challenge), challengeMessage: challenge, now: now)
                Issue.record("accepted, expected: \(message)")
            } catch {
                #expect(error.localizedDescription.contains(message), "\(error), expected: \(message)")
            }
        }
    }

    @Test mutating func rejectsMismatchedAttestKey() {
        let changes: [(String, (inout FakeAuditee.Attestation) -> Void)] = [
            ("attest key has invalid purposes", { $0.purposes = [2, 3] }),
            ("attestation security level", { $0.securityLevel = 1 }),
            ("KeyMint security level", { $0.keyMintSecurityLevel = 1 }),
            ("lock state", { $0.isLocked = false }),
            ("verified boot state", { $0.bootState = 0 }),
            ("verified boot key", { $0.bootKey = String(repeating: "00", count: 32) }),
            ("attest key not origin generated", { $0.origin = 1 }),
            ("expected attest key only usable", { $0.allApplications = true }),
            ("challenge", { $0.challenge = Data(count: 32) }),
            ("application", { $0.appVersion = 91 }),
            ("attestation version", { $0.version = 400 }),
            ("KeyMint version", { $0.keyMintVersion = 400 }),
            ("OS version", { $0.osVersion = 150000 }),
            ("OS patch level", { $0.osPatchLevel = 202510 }),
            ("vendor patch level", { $0.vendorPatchLevel = 20251005 }),
            ("boot patch level", { $0.bootPatchLevel = 20251005 }),
            ("verified boot hash", { $0.bootHash = Data(count: 32) }),
        ]
        for (message, change) in changes {
            auditee = FakeAuditee()
            var attestKey = FakeAuditee.Attestation()
            attestKey.purposes = [7]
            change(&attestKey)
            let auditor = Auditor(storeURL: auditor.storeURL, roots: [auditee.root])
            do {
                let challenge = try auditor.challengeMessage()
                _ = try auditor.verify(
                    auditee.respond(to: challenge, attestKeyAttestation: attestKey), challengeMessage: challenge, now: now)
                Issue.record("accepted, expected: \(message)")
            } catch {
                #expect(error.localizedDescription.contains(message), "\(error), expected: \(message)")
            }
        }
    }

    @Test mutating func rejectsBadChains() {
        let trusted = auditee
        auditee = FakeAuditee() // consistent in itself, but with a root of its own
        expectFailure("not a valid key attestation root")
        auditee = auditee.unpaired()
        expectFailure("signature verification failed") { $0[3] = trusted.root }
        auditee = trusted
        auditee = auditee.unpaired()
        expectFailure("signature verification failed") { $0[1] = FakeAuditee.certificate(for: .init(), signedBy: .init()) }
        auditee = auditee.unpaired()
        expectFailure("missing per-pairing attest key") { [auditee] in
            $0[1] = FakeAuditee.certificate(for: auditee.attestKey, signedBy: auditee.intermediateKey)
        }
        auditee = auditee.unpaired()
        expectFailure("too short") { $0.removeLast(2) }
        auditee = auditee.unpaired()
        expectFailure("empty certificate chain") { $0 = [] }
        auditee = auditee.unpaired()
        auditee.intermediateHasAttestation = true
        expectFailure("only initial key and attest key")
        auditee = auditee.unpaired()
        auditee.intermediateHasAttestation = false
        auditee.intermediateExpiry = now - 1
        expectFailure("certificate expired")
        auditee = auditee.unpaired()
        expectFailure("certificate is not valid until", at: Date(timeIntervalSince1970: -1))
        auditee = auditee.unpaired()
        expectFailure("duplicate attestation extension") {
            $0[0] = FakeAuditee.certificate(
                for: .init(), signedBy: .init(),
                attestation: FakeAuditee.Attestation().encoded(challenge: Data()), attestationCount: 2)
        }
    }

    @Test mutating func rejectsWrongOuterSignature() throws {
        expectFailure("signature verification failed", signWith: .init())
        try auditor.clearPairings()
        auditee = auditee.unpaired()
        try run()
        // Same hardware and valid fresh attestation, but not the key that was paired.
        expectFailure("signature verification failed", signWith: .init())
    }

    @Test mutating func rejectsUnknownPairingAndChangedPins() throws {
        try run()
        auditee.attestation.bootKey = "CD7479653AA88208F9F03034810EF9B7B0AF8A9D41E2000E458AC403A2ACB233" // Pixel 8
        expectFailure("attest key verified boot key does not match")
        auditee.attestation.bootKey = FakeAuditee.Attestation().bootKey
        auditee.attestation.package = "app.attestation.auditor.play"
        auditee.attestation.signer = "075335BD7B54C965222B5284D2A1FDEF1198AE45EC7B09A4934287A0E3A243C7"
        expectFailure("App variant mismatch")
        auditee.attestation = .init()
        // An intermediate that was not pinned, although it leads to the same root.
        expectFailure("certificate chain mismatch") { [auditee] in
            $0[2] = FakeAuditee.certificate(for: auditee.intermediateKey, signedBy: auditee.rootKey)
        }
        // Also leads to the same root, which is there twice.
        expectFailure("certificate chain length mismatch") { $0.append($0[3]) }
        try auditor.clearPairings()
        expectFailure("Pairing data for this Auditee is missing")
    }

    @Test mutating func rejectsPairingWithTheWrongPersistentKey() throws {
        try run()
        var store = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: auditor.storeURL)) as? [String: Any])
        var pairings = try #require(store["pairings"] as? [String: [String: Any]])
        let identity = try #require(pairings.keys.first)
        var certificates = try #require(pairings[identity]?["certificates"] as? [String])
        certificates[0] = certificates[1]
        pairings[identity]?["certificates"] = certificates
        store["pairings"] = pairings
        try JSONSerialization.data(withJSONObject: store).write(to: auditor.storeURL)
        expectFailure("corrupt Auditor pinning data")
    }

    @Test mutating func reportsChangesSinceLastVerification() throws {
        #expect(try run().changes == [])
        #expect(try run().changes == [])

        auditee.attestation.osPatchLevel = 202512
        auditee.flags |= 1 << 3 // USB debugging
        auditee.osState = Data([0, 0, 0xFD, 0x20, 4, 0xFF, 1]) // USB port on, no user count, OEM unlocking
        #expect(try run().changes == [
            .init(label: "Pinned OS patch level", value: "2025-11 → 2025-12"),
            .init(label: "Android Debug Bridge enabled", value: "no → yes"),
            .init(label: "OEM unlocking allowed", value: "no → yes"),
            .init(label: "USB-C port security mode", value: "Charging-only when locked, except before first unlock → On"),
            .init(label: "User count", value: "2 → not reported"),
        ])
        #expect(try run().changes == [])

        // A rejected verification must not become the state to compare with.
        auditee.flags &= ~(1 << 3)
        expectFailure("signature verification failed", signWith: .init())
        #expect(try run().changes.map(\.value) == ["yes → no"])
    }

    /// Pairings stored by the first version of the app have no OS state.
    @Test mutating func keepsPairingsWithoutRecordedState() throws {
        try run()
        var store = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: auditor.storeURL)) as? [String: Any])
        var pairings = try #require(store["pairings"] as? [String: [String: Any]])
        for key in pairings.keys { #expect(pairings[key]?.removeValue(forKey: "osState") != nil) }
        store["pairings"] = pairings
        try JSONSerialization.data(withJSONObject: store).write(to: auditor.storeURL)

        let report = try run()
        #expect(report.isStrong)
        #expect(report.changes == [])
        #expect(try run().changes == [])
    }

    @Test mutating func listsPairedDevices() throws {
        #expect(try auditor.pairedDevices().isEmpty)
        let grapheneOS = try run()
        let first = auditee
        auditee = auditee.unpaired(persistentKey: .init())
        auditee.attestation.bootKey = "ACB5A4DD184E2C44CFA6A53D2D5C5E8674C9498A59F8AE8019942AC1FCEB1E6C"
        auditee.attestation.bootState = 0
        try run(at: now + 10)
        func os(_ device: PairedDevice) -> String? { device.rows.first { $0.label == "OS" }?.value }
        #expect(try auditor.pairedDevices().map(os) == ["Stock", "GrapheneOS"])

        // Verifying again moves a device up and updates its record.
        auditee = first
        auditee.attestation.osPatchLevel = 202512
        try run(at: now + 20)
        let devices = try auditor.pairedDevices()
        #expect(devices.map(os) == ["GrapheneOS", "Stock"])
        #expect(devices[0].name == "Google Pixel 9")
        #expect(devices[0].rows.contains(.init(label: "OS patch level", value: "2025-12")))
        #expect(devices[0].rows.last?.value
            == value("Pairing identity (hash of pinned hardware-backed key)", in: grapheneOS))

        try auditor.clearPairings()
        #expect(try auditor.pairedDevices().isEmpty)
    }

    @Test mutating func keepsDamagedPairingsUntilCleared() throws {
        try run()
        try Data("{".utf8).write(to: auditor.storeURL)
        #expect(throws: VerificationError.self) { try auditor.challengeMessage() }
        #expect(try Data(contentsOf: auditor.storeURL) == Data("{".utf8))
        try auditor.clearPairings()
        try auditor.clearPairings() // nothing left to clear
        #expect(throws: Never.self) { try auditor.challengeMessage() }
    }
}

struct DERTests {
    @Test(arguments: [
        ([0x02, 0x01, 0x00], 0),
        ([0x0A, 0x01, 0x02], 2), // ENUMERATED
        ([0x02, 0x02, 0x00, 0x80], 128),
        ([0x02, 0x04, 0x7F, 0xFF, 0xFF, 0xFF], Int(Int32.max)),
    ] as [([UInt8], Int)])
    func acceptsInteger(bytes: [UInt8], value: Int) throws {
        #expect(try DERReader.single(bytes[...]).integer() == value)
    }

    @Test(arguments: [
        [0x02, 0x00], // empty
        [0x02, 0x01, 0x80], // negative
        [0x02, 0x02, 0x00, 0x7F], // padded
        [0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00], // 2^31
        [0x02, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0], // would overflow
        [0x04, 0x01, 0x00], // OCTET STRING
    ] as [[UInt8]])
    func rejectsInteger(bytes: [UInt8]) throws {
        let value = try DERReader.single(bytes[...])
        #expect(throws: VerificationError.self) { try value.integer() }
    }

    @Test func booleanIsStrict() throws {
        #expect(try DERReader.single([0x01, 0x01, 0xFF]).boolean())
        #expect(try !DERReader.single([0x01, 0x01, 0x00]).boolean())
        for bytes: ArraySlice<UInt8> in [[0x01, 0x01, 0x01], [0x01, 0x00], [0x02, 0x01, 0x00]] {
            let value = try DERReader.single(bytes)
            #expect(throws: VerificationError.self) { try value.boolean() }
        }
    }

    @Test func readsLongForms() throws {
        let long = try DERReader.single([0x04, 0x81, 0x80] + ArraySlice(repeating: 7, count: 0x80))
        #expect(long.content.count == 0x80)
        #expect(try DERReader.single([0xBF, 0x85, 0x40, 0x00]).tag == .explicit(704))
    }

    @Test(arguments: [
        [], [0x04], [0x04, 0x02, 0x05], // truncated
        [0x04, 0x01, 0x05, 0x00], // trailing data
        [0x04, 0x80, 0x00, 0x00], // indefinite length
        [0x04, 0x81, 0x01, 0x05], // length that fits the short form
        [0x04, 0x82, 0x00, 0x80] + [UInt8](repeating: 0, count: 0x80), // padded length
        [0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00], // length of more than 4 bytes
        [0xBF, 0x1E, 0x00], // tag number that fits the short form
        [0xBF, 0x80, 0x1F, 0x00], // padded tag number
        [0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00], // tag number that is too large
        [0x41, 0x00], // application class
    ] as [[UInt8]])
    func rejectsMalformed(bytes: [UInt8]) {
        #expect(throws: VerificationError.self) { try DERReader.single(bytes[...]) }
    }
}

struct QRCodeTests {
    private func scan(_ image: CGImage) throws -> CIQRCodeDescriptor {
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        let scaled = CIImage(cgImage: image).samplingNearest().transformed(by: .init(scaleX: 8, y: 8))
        let feature = try #require(detector?.features(in: scaled).first as? CIQRCodeFeature)
        return try #require(feature.symbolDescriptor)
    }

    @Test func challengeSurvivesScanning() throws {
        // Every byte value, including ones that look like other encodings.
        for start in stride(from: 0, to: 256, by: 51) {
            let message = Data((0..<65).map { UInt8(truncatingIfNeeded: start + $0) })
            let descriptor = try scan(#require(QRCode.image(challengeMessage: message)))
            #expect(try QRCode.bytes(in: descriptor) == message)
        }
    }

    @Test func recognizesAnotherAuditorsChallenge() throws {
        let auditor = Auditor(
            storeURL: URL.temporaryDirectory.appending(path: UUID().uuidString).appending(path: "pairings.json"), roots: [])
        let challenge = try auditor.challengeMessage()
        #expect(Auditor.isChallengeMessage(challenge))
        #expect(!Auditor.isChallengeMessage(challenge + [0]))
        #expect(!Auditor.isChallengeMessage(challenge.dropLast()))
        #expect(!Auditor.isChallengeMessage(Data("https://example.com/".utf8) + Data(repeating: 0x61, count: 45)))
    }

    /// Laid out like ZXing does for the Android app: ECI header, byte mode, 16 bit length.
    @Test func readsLargestCode() throws {
        let message = Data((0..<2940).map { _ in UInt8.random(in: 0...255) })
        var payload = Data([0x70, 0x14]) + FakeAuditee.bigEndian(UInt16(message.count)) + message + Data([0])
        while payload.count < 2956 { payload.append(payload.count.isMultiple(of: 2) ? 0xEC : 0x11) }
        let descriptor = try #require(CIQRCodeDescriptor(
            payload: payload, symbolVersion: 40, maskPattern: 3, errorCorrectionLevel: .levelL))
        #expect(try QRCode.bytes(in: descriptor) == message)

        let filter = CIFilter(name: "CIBarcodeGenerator", parameters: ["inputBarcodeDescriptor": descriptor])
        let code = try #require(filter?.outputImage)
        let frame = code.extent.insetBy(dx: -4, dy: -4)
        let image = try #require(CIContext().createCGImage(
            code.composited(over: CIImage(color: .white).cropped(to: frame)), from: frame))
        #expect(try QRCode.bytes(in: scan(image)) == message)
    }

    @Test func rejectsOtherCodes() throws {
        // Numeric mode, then a byte segment that is longer than the code.
        for bytes: [UInt8] in [[0x10, 0x00], [0x4F, 0xF0], []] {
            let descriptor = try #require(CIQRCodeDescriptor(
                payload: Data(bytes), symbolVersion: 1, maskPattern: 0, errorCorrectionLevel: .levelL))
            #expect(throws: VerificationError.self) { try QRCode.bytes(in: descriptor) }
        }
    }
}
