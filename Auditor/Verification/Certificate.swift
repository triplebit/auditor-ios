import Foundation
import Security

/// The parts of an X.509 certificate that attestation needs.
///
/// Security.framework is only used for the signatures. Its certificate evaluation applies TLS style
/// rules that key attestation chains do not follow, such as rejecting expired roots.
struct Certificate {
    let encoded: Data
    let publicKey: SecKey
    /// The key attestation extension, if the certificate has one.
    let attestation: KeyDescription?
    private let notBefore: Date
    private let notAfter: Date
    private let signedPart: Data
    private let signatureAlgorithm: SecKeyAlgorithm
    private let signature: Data

    init(_ encoded: Data) throws {
        var certificate = try DERReader.single(ArraySlice(encoded)).reader(.sequence)
        let tbs = try certificate.next(.sequence)
        let algorithm = try certificate.next(.sequence)
        signature = Data(try Self.bits(certificate.next(.bitString)))
        guard certificate.isAtEnd else { throw VerificationError("malformed certificate") }

        self.encoded = encoded
        signedPart = Data(tbs.encoded)

        var fields = try tbs.reader(.sequence)
        _ = try fields.nextIfPresent(.explicit(0)) // version
        _ = try fields.next(.integer) // serial number
        guard try fields.next(.sequence).encoded == algorithm.encoded else {
            throw VerificationError("certificate signature algorithms do not match")
        }
        signatureAlgorithm = try Self.signatureAlgorithm(algorithm)
        _ = try fields.next(.sequence) // issuer
        let validity = try fields.next(.sequence).children(.sequence)
        guard validity.count == 2 else { throw VerificationError("malformed certificate validity") }
        notBefore = try Self.date(validity[0])
        notAfter = try Self.date(validity[1])
        _ = try fields.next(.sequence) // subject
        publicKey = try Self.publicKey(fields.next(.sequence))

        var attestation: KeyDescription?
        while !fields.isAtEnd {
            let field = try fields.next()
            guard field.tag == .explicit(3) else { continue }
            for value in try DERReader.single(field.content).children(.sequence) {
                var fields = try value.reader(.sequence)
                guard try fields.next(.objectIdentifier).content.elementsEqual(KeyDescription.oid) else { continue }
                _ = try fields.nextIfPresent(.boolean) // critical
                guard attestation == nil else { throw VerificationError("duplicate attestation extension") }
                attestation = try KeyDescription(fields.next(.octetString).content)
            }
        }
        self.attestation = attestation
    }

    func checkValidity(at date: Date) throws {
        guard date >= notBefore else {
            throw VerificationError("certificate is not valid until \(notBefore.formatted()). Check the date and time on both devices.")
        }
        guard date <= notAfter else {
            throw VerificationError("certificate expired at \(notAfter.formatted()). Check the date and time on both devices.")
        }
    }

    func checkSignature(from issuer: Certificate) throws {
        guard SecKeyVerifySignature(
            issuer.publicKey, signatureAlgorithm, signedPart as CFData, signature as CFData, nil)
        else { throw VerificationError("certificate signature verification failed") }
    }

    private static func bits(_ value: DERValue) throws -> ArraySlice<UInt8> {
        guard try value.contents(.bitString).first == 0 else { throw VerificationError("malformed bit string") }
        return value.content.dropFirst()
    }

    private static func signatureAlgorithm(_ value: DERValue) throws -> SecKeyAlgorithm {
        var fields = try value.reader(.sequence)
        switch Array(try fields.next(.objectIdentifier).content) {
        // 1.2.840.113549.1.1.11, sha256WithRSAEncryption
        case [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]: return .rsaSignatureMessagePKCS1v15SHA256
        // 1.2.840.10045.4.3.2, ecdsa-with-SHA256
        case [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]: return .ecdsaSignatureMessageX962SHA256
        // 1.2.840.10045.4.3.3, ecdsa-with-SHA384
        case [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]: return .ecdsaSignatureMessageX962SHA384
        default: throw VerificationError("unsupported certificate signature algorithm")
        }
    }

    private static func publicKey(_ value: DERValue) throws -> SecKey {
        var fields = try value.reader(.sequence)
        var algorithm = try fields.next(.sequence).reader(.sequence)
        let type: CFString
        switch Array(try algorithm.next(.objectIdentifier).content) {
        case [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]: // 1.2.840.113549.1.1.1, rsaEncryption
            type = kSecAttrKeyTypeRSA
        case [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]: // 1.2.840.10045.2.1, ecPublicKey
            let curve = Array(try algorithm.next(.objectIdentifier).content)
            guard curve == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] // 1.2.840.10045.3.1.7, P-256
                || curve == [0x2B, 0x81, 0x04, 0x00, 0x22] // 1.3.132.0.34, P-384
            else { throw VerificationError("unsupported certificate curve") }
            type = kSecAttrKeyTypeECSECPrimeRandom
        default:
            throw VerificationError("unsupported certificate key type")
        }
        let attributes = [kSecAttrKeyType: type, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        guard let key = SecKeyCreateWithData(
            Data(try bits(fields.next(.bitString))) as CFData, attributes as CFDictionary, nil)
        else { throw VerificationError("malformed certificate public key") }
        return key
    }

    private static func date(_ value: DERValue) throws -> Date {
        var text = String(decoding: value.content, as: UTF8.self)
        if value.tag == .utcTime {
            text = (text >= "50" ? "19" : "20") + text
        } else {
            _ = try value.contents(.generalizedTime)
        }
        let digits = text.utf8.dropLast().map { Int32($0) - 48 }
        guard text.last == "Z", digits.count == 14, digits.allSatisfy((0...9).contains) else {
            throw VerificationError("malformed certificate date")
        }
        func pair(_ index: Int) -> Int32 { digits[index] * 10 + digits[index + 1] }
        var time = tm()
        time.tm_year = pair(0) * 100 + pair(2) - 1900
        time.tm_mon = pair(4) - 1
        time.tm_mday = pair(6)
        time.tm_hour = pair(8)
        time.tm_min = pair(10)
        time.tm_sec = pair(12)
        return Date(timeIntervalSince1970: TimeInterval(timegm(&time)))
    }
}
