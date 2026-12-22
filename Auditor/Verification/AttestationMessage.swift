import Foundation
import zlib

/// The message the Auditee shows as a QR code. Integers are big-endian.
///
///     protocol version                      1 byte
///     length of the compressed chain        2 bytes
///     certificate chain, compressed         for each certificate: length (2 bytes), certificate
///     fingerprint                           32 bytes
///     flags                                 4 bytes, see `OSState.Flags`
///     auto reboot timeout in seconds        4 bytes
///     USB-C port security mode              1 byte
///     user count                            1 byte
///     OEM unlocking allowed                 1 byte
///     signature of everything above         the rest
///
/// Upstream: `verifySerialized` and `decodeChain`, with the layout in a comment above
/// `PROTOCOL_VERSION`.
struct AttestationMessage {
    static let protocolVersion: UInt8 = 7
    private static let minimumProtocolVersion: UInt8 = 6
    /// In bytes, after decompression. Upstream: `MAX_ENCODED_CHAIN_LENGTH`.
    private static let maximumChainLength = 5000

    let chain: [Certificate]
    /// SHA-256 of the certificate of the pairing's persistent key.
    let fingerprint: Data
    let osState: OSState
    let signedPart: Data
    let signature: Data

    init(_ message: Data) throws {
        var reader = ByteReader(message)
        let version = try reader.read(1)[0]
        guard version <= Self.protocolVersion else {
            throw VerificationError("invalid protocol version: \(version)\n\nCheck that the scanned QR code is from the Auditor app, and that this app is up to date.")
        }
        guard version >= Self.minimumProtocolVersion else {
            throw VerificationError("Auditee protocol version too old: \(version)")
        }
        let compressedChain = try reader.read(reader.integer(Int16.self))
        chain = try Self.certificates(
            in: Self.inflate(compressedChain, dictionary: Self.dictionary(version: version)))
        fingerprint = try reader.read(32)
        osState = try OSState(&reader)
        signature = reader.rest
        signedPart = Data(message.dropLast(signature.count))
    }

    static func dictionary(version: UInt8) throws -> Data {
        try resource(version < 7 ? "deflate_dictionary_4" : "deflate_dictionary_5", "bin")
    }

    static func googleRoots() throws -> [Data] {
        try (0...4).map { try resource("google_root_\($0)", "der") }
    }

    private static func resource(_ name: String, _ type: String) throws -> Data {
        guard let url = Bundle.main.url(forResource: name, withExtension: type) else {
            throw VerificationError("missing app resource: \(name)")
        }
        return try Data(contentsOf: url)
    }

    private static func certificates(in chain: Data) throws -> [Certificate] {
        var reader = ByteReader(chain)
        var certificates: [Certificate] = []
        while !reader.rest.isEmpty {
            certificates.append(try Certificate(reader.read(reader.integer(Int16.self))))
        }
        return certificates
    }

    /// Raw DEFLATE with a preset dictionary, which Apple's Compression framework does not support.
    private static func inflate(_ compressed: Data, dictionary: Data) throws -> Data {
        var stream = z_stream()
        guard inflateInit2_(&stream, -MAX_WBITS, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            throw VerificationError("failed to initialize decompression")
        }
        defer { inflateEnd(&stream) }
        var input = [UInt8](compressed)
        var output = [UInt8](repeating: 0, count: maximumChainLength)
        let status = dictionary.withUnsafeBytes { dictionary in
            input.withUnsafeMutableBufferPointer { input in
                output.withUnsafeMutableBufferPointer { output in
                    stream.next_in = input.baseAddress
                    stream.avail_in = uInt(input.count)
                    stream.next_out = output.baseAddress
                    stream.avail_out = uInt(output.count)
                    guard zlib.inflateSetDictionary(
                        &stream, dictionary.bindMemory(to: UInt8.self).baseAddress, uInt(dictionary.count)) == Z_OK
                    else { return Z_DATA_ERROR }
                    return zlib.inflate(&stream, Z_FINISH)
                }
            }
        }
        guard status == Z_STREAM_END else {
            throw VerificationError("certificate chain is damaged or too large")
        }
        return Data(output.prefix(Int(stream.total_out)))
    }
}

/// Settings reported by the OS, which is itself verified but could have been exploited since boot.
struct OSState: Codable {
    /// Upstream: `OS_ENFORCED_FLAGS_*`. Bits 6 and 8 are obsolete there, and other bits are ignored.
    struct Flags: OptionSet, Codable {
        let rawValue: UInt32
        static let userProfileSecure = Flags(rawValue: 1 << 0)
        static let accessibility = Flags(rawValue: 1 << 1)
        static let deviceAdmin = Flags(rawValue: 1 << 2)
        static let adbEnabled = Flags(rawValue: 1 << 3)
        static let addUsersWhenLocked = Flags(rawValue: 1 << 4)
        static let enrolledBiometrics = Flags(rawValue: 1 << 5)
        static let deviceAdminNonSystem = Flags(rawValue: 1 << 7)
        static let systemUser = Flags(rawValue: 1 << 9)
    }

    let flags: Flags
    // The values below are -1 when the OS does not report them and -2 when it reported nonsense.
    let autoRebootSeconds: Int32
    let portSecurityMode: Int8
    let userCount: Int8
    let oemUnlockAllowed: Int8

    init(_ reader: inout ByteReader) throws {
        flags = Flags(rawValue: try reader.integer(UInt32.self))
        guard !flags.contains(.deviceAdminNonSystem) || flags.contains(.deviceAdmin) else {
            throw VerificationError("invalid device administrator state")
        }
        autoRebootSeconds = try reader.integer(Int32.self)
        portSecurityMode = try reader.integer(Int8.self)
        userCount = try reader.integer(Int8.self)
        oemUnlockAllowed = try reader.integer(Int8.self)
    }
}

struct ByteReader {
    private(set) var rest: Data

    init(_ data: Data) { rest = data }

    mutating func read(_ count: some BinaryInteger) throws -> Data {
        guard count >= 0, count <= rest.count else { throw VerificationError("incomplete attestation data") }
        defer { rest = rest.dropFirst(Int(count)) }
        return Data(rest.prefix(Int(count)))
    }

    /// Reads a big-endian integer.
    mutating func integer<T: FixedWidthInteger>(_: T.Type) throws -> T {
        try read(T.bitWidth / 8).reduce(0) { $0 << 8 | T(truncatingIfNeeded: $1) }
    }
}
