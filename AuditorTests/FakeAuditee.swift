import CryptoKit
import Foundation
import zlib
@testable import Auditor

/// Produces the messages an Android Auditor would, with a root of its own in place of Google's.
struct FakeAuditee {
    /// Everything a test may want to falsify in a key's attestation.
    struct Attestation {
        var version = 300
        var keyMintVersion = 300
        var securityLevel = 2
        var keyMintSecurityLevel = 2
        var challenge: Data?
        var package = "app.attestation.auditor"
        var appVersion = 90
        var packageCount = 1
        var signerCount = 1
        var signer = "990E04F0864B19F14F84E0E432F7A393F297AB105A22C1E1B10B442A4A62C42C"
        var purposes = [2, 3]
        var origin = 0
        var allApplications = false
        var bootKey = "9E6A8F3E0D761A780179F93ACD5721BA1AB7C8C537C7761073C0A754B0E932DE" // Pixel 9
        var isLocked = true
        var bootState = 1
        var bootHash = Data(repeating: 7, count: 32)
        var osVersion = 160000
        var osPatchLevel = 202511
        var vendorPatchLevel = 20251105
        var bootPatchLevel = 20251105

        func encoded(challenge: Data) -> Data {
            let packageInfo = DER.sequence(DER.octets(Data(package.utf8)), DER.integer(appVersion))
            let packages = DER.set(Data([Data](repeating: packageInfo, count: packageCount).joined()))
            let digest = signer.isEmpty ? Data() : DER.octets(Data(hex: signer))
            let digests = DER.set(Data([Data](repeating: digest, count: signerCount).joined()))
            let rootOfTrust = DER.sequence(
                DER.octets(Data(hex: bootKey)), DER.tlv([0x01], Data([isLocked ? 0xFF : 0])),
                DER.integer(bootState, tag: 0x0A), DER.octets(bootHash))
            let hardware = [
                DER.explicit(1, DER.set(purposes.map { DER.integer($0) }.reduce(Data(), +))),
                allApplications ? DER.explicit(600, DER.tlv([0x05], Data())) : Data(),
                DER.explicit(702, DER.integer(origin)), DER.explicit(704, rootOfTrust),
                DER.explicit(705, DER.integer(osVersion)), DER.explicit(706, DER.integer(osPatchLevel)),
                DER.explicit(718, DER.integer(vendorPatchLevel)), DER.explicit(719, DER.integer(bootPatchLevel)),
                DER.explicit(724, DER.octets(Data([1]))), // module hash, which Auditor ignores
            ].reduce(Data(), +)
            return DER.sequence(
                DER.integer(version), DER.integer(securityLevel, tag: 0x0A),
                DER.integer(keyMintVersion), DER.integer(keyMintSecurityLevel, tag: 0x0A),
                DER.octets(self.challenge ?? challenge), DER.octets(Data()),
                DER.sequence(DER.explicit(709, DER.octets(DER.sequence(packages, digests)))),
                DER.sequence(hardware))
        }
    }

    static let now = Date(timeIntervalSince1970: 1_763_000_000)

    let rootKey: P256.Signing.PrivateKey
    let root: Data
    let intermediateKey = P256.Signing.PrivateKey()
    let attestKey = P256.Signing.PrivateKey()
    var persistentKey = P256.Signing.PrivateKey()

    var attestation = Attestation()
    var protocolVersion: UInt8 = 7
    var flags: UInt32 = 1 | 1 << 5 | 1 << 9
    var osState = Data([0, 0, 0xFD, 0x20, 3, 2, 0]) // reboot after 18 hours, USB mode, users, OEM unlock
    var intermediateExpiry = now + 3600
    var intermediateHasAttestation = false

    // Fixed by the pairing.
    private(set) var persistentCertificate: Data?
    private(set) var attestChain: [Data] = []

    init() {
        rootKey = P256.Signing.PrivateKey()
        root = Self.certificate(for: rootKey, signedBy: rootKey, notAfter: Self.now - 1) // expired, like Google's first
    }

    /// The same device after clearing its Auditee pairings.
    func unpaired(persistentKey: P256.Signing.PrivateKey? = nil) -> FakeAuditee {
        var copy = self
        copy.persistentKey = persistentKey ?? copy.persistentKey
        copy.persistentCertificate = nil
        return copy
    }

    /// Answers a challenge, pairing first if this device has not done so.
    mutating func respond(
        to challengeMessage: Data, attestKeyAttestation: Attestation? = nil, signWith signer: P256.Signing.PrivateKey? = nil,
        editChain: (inout [Data]) -> Void = { _ in }
    ) throws -> Data {
        let challenge = challengeMessage.suffix(32)
        let isPaired = persistentCertificate != nil
        let leafKey = isPaired ? P256.Signing.PrivateKey() : persistentKey
        let leaf = Self.certificate(
            for: leafKey, signedBy: attestKey, attestation: attestation.encoded(challenge: challenge))
        if !isPaired {
            var attestation = attestKeyAttestation ?? self.attestation
            if attestKeyAttestation == nil { attestation.purposes = [7] }
            persistentCertificate = leaf
            attestChain = [
                Self.certificate(
                    for: attestKey, signedBy: intermediateKey, attestation: attestation.encoded(challenge: challenge)),
                Self.certificate(
                    for: intermediateKey, signedBy: rootKey, notAfter: intermediateExpiry,
                    attestation: intermediateHasAttestation ? attestation.encoded(challenge: challenge) : nil),
                root,
            ]
        }
        var chain = [leaf] + attestChain
        editChain(&chain)

        let compressed = try Self.compress(
            chain.map { Self.bigEndian(UInt16($0.count)) + $0 }.reduce(Data(), +),
            dictionary: AttestationMessage.dictionary(version: protocolVersion))
        let message = Data([protocolVersion]) + Self.bigEndian(UInt16(compressed.count)) + compressed
            + Data(SHA256.hash(data: persistentCertificate!)) + Self.bigEndian(flags) + osState
        return message + (try (signer ?? persistentKey).signature(for: message).derRepresentation)
    }

    static func bigEndian(_ value: some FixedWidthInteger) -> Data {
        withUnsafeBytes(of: value.bigEndian) { Data($0) }
    }

    static func certificate(
        for key: P256.Signing.PrivateKey, signedBy issuer: P256.Signing.PrivateKey,
        notAfter: Date = now + 1_000_000, attestation: Data? = nil, attestationCount: Int = 1
    ) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .gmt
        formatter.dateFormat = "yyyyMMddHHmmss'Z'"
        let algorithm = DER.sequence(DER.tlv([0x06], Data([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])))
        let extensions = attestation.map {
            let value = DER.sequence(DER.tlv([0x06], Data(KeyDescription.oid)), DER.octets($0))
            return DER.explicit(3, DER.sequence(Data([Data](repeating: value, count: attestationCount).joined())))
        }
        let tbs = DER.sequence(
            DER.explicit(0, DER.integer(2)), DER.integer(1), algorithm, DER.sequence(),
            DER.sequence(
                DER.tlv([0x17], Data("700101000000Z".utf8)),
                DER.tlv([0x18], Data(formatter.string(from: notAfter).utf8))),
            DER.sequence(), key.publicKey.derRepresentation, extensions ?? Data())
        let signature = try! issuer.signature(for: tbs).derRepresentation
        return DER.sequence(tbs, algorithm, DER.tlv([0x03], Data([0]) + signature))
    }

    static func compress(_ data: Data, dictionary: Data) throws -> Data {
        var stream = z_stream()
        deflateInit2_(&stream, 9, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
        defer { deflateEnd(&stream) }
        var input = [UInt8](data), output = [UInt8](repeating: 0, count: data.count + 1000)
        let dictionary = [UInt8](dictionary)
        deflateSetDictionary(&stream, dictionary, uInt(dictionary.count))
        input.withUnsafeMutableBufferPointer { input in
            output.withUnsafeMutableBufferPointer { output in
                stream.next_in = input.baseAddress
                stream.avail_in = uInt(input.count)
                stream.next_out = output.baseAddress
                stream.avail_out = uInt(output.count)
                precondition(deflate(&stream, Z_FINISH) == Z_STREAM_END)
            }
        }
        return Data(output.prefix(Int(stream.total_out)))
    }
}

enum DER {
    static func tlv(_ tag: [UInt8], _ content: Data) -> Data {
        let count = content.count
        let length: [UInt8] = count < 0x80 ? [UInt8(count)]
            : count < 0x100 ? [0x81, UInt8(count)] : [0x82, UInt8(count >> 8), UInt8(count & 0xFF)]
        return Data(tag + length) + content
    }
    static func sequence(_ items: Data...) -> Data { tlv([0x30], items.reduce(Data(), +)) }
    static func set(_ content: Data) -> Data { tlv([0x31], content) }
    static func octets(_ content: Data) -> Data { tlv([0x04], content) }
    static func integer(_ value: Int, tag: UInt8 = 0x02) -> Data {
        var bytes = Array(FakeAuditee.bigEndian(value).drop { $0 == 0 })
        if bytes.first ?? 0x80 >= 0x80 { bytes.insert(0, at: 0) }
        return tlv([tag], Data(bytes))
    }
    static func explicit(_ number: Int, _ content: Data) -> Data {
        tlv(number < 31 ? [0xA0 | UInt8(number)]
            : [0xBF, 0x80 | UInt8(number >> 7), UInt8(number & 0x7F)], content)
    }
}

extension Data {
    init(hex: String) {
        self = Data(stride(from: 0, to: hex.count, by: 2).map {
            UInt8(hex.dropFirst($0).prefix(2), radix: 16)!
        })
    }
}
