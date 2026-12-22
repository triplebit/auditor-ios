import Foundation

/// Any reason an attestation was rejected. The message is shown to the user.
struct VerificationError: LocalizedError, Equatable {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// One strictly decoded DER element.
struct DERValue {
    struct Tag: Equatable {
        let number: Int
        var isContextSpecific = false
        var isConstructed = false

        static let boolean = Tag(number: 1)
        static let integer = Tag(number: 2)
        static let bitString = Tag(number: 3)
        static let octetString = Tag(number: 4)
        static let objectIdentifier = Tag(number: 6)
        static let enumerated = Tag(number: 10)
        static let utcTime = Tag(number: 23)
        static let generalizedTime = Tag(number: 24)
        static let sequence = Tag(number: 16, isConstructed: true)
        static let set = Tag(number: 17, isConstructed: true)
        static func explicit(_ number: Int) -> Tag {
            Tag(number: number, isContextSpecific: true, isConstructed: true)
        }
    }

    let tag: Tag
    let content: ArraySlice<UInt8>
    /// The whole element, including its tag and length.
    let encoded: ArraySlice<UInt8>

    func contents(_ expected: Tag) throws -> ArraySlice<UInt8> {
        guard tag == expected else { throw VerificationError("unexpected ASN.1 type") }
        return content
    }

    func reader(_ expected: Tag) throws -> DERReader {
        DERReader(try contents(expected))
    }

    func children(_ expected: Tag) throws -> [DERValue] {
        var reader = try reader(expected)
        var values: [DERValue] = []
        while !reader.isAtEnd { values.append(try reader.next()) }
        return values
    }

    /// An INTEGER or ENUMERATED within 0...Int32.max, the range the Android Auditor accepts.
    func integer() throws -> Int {
        guard tag == .integer || tag == .enumerated, let first = content.first else {
            throw VerificationError("ASN.1 integer expected")
        }
        let isPadded = content.count > 1 && first == 0 && content.dropFirst().first! < 0x80
        guard first < 0x80, !isPadded, content.count <= 5 else {
            throw VerificationError("ASN.1 integer out of bounds")
        }
        let value = content.reduce(0) { $0 << 8 | Int($1) }
        guard value <= Int(Int32.max) else { throw VerificationError("ASN.1 integer out of bounds") }
        return value
    }

    func boolean() throws -> Bool {
        switch Array(try contents(.boolean)) {
        case [0xFF]: true
        case [0x00]: false
        default: throw VerificationError("invalid ASN.1 boolean")
        }
    }
}

struct DERReader {
    private var rest: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) { rest = bytes }

    var isAtEnd: Bool { rest.isEmpty }

    /// Decodes data that must consist of exactly one element.
    static func single(_ bytes: ArraySlice<UInt8>) throws -> DERValue {
        var reader = DERReader(bytes)
        let value = try reader.next()
        guard reader.isAtEnd else { throw VerificationError("trailing data after ASN.1 value") }
        return value
    }

    mutating func next(_ expected: DERValue.Tag) throws -> DERValue {
        let value = try next()
        _ = try value.contents(expected)
        return value
    }

    mutating func nextIfPresent(_ expected: DERValue.Tag) throws -> DERValue? {
        var lookahead = self
        guard !isAtEnd, let value = try? lookahead.next(), value.tag == expected else { return nil }
        self = lookahead
        return value
    }

    mutating func next() throws -> DERValue {
        let start = rest
        let tag = try readTag()
        let length = try readLength()
        guard length <= rest.count else { throw VerificationError("truncated ASN.1 value") }
        let content = rest.prefix(length)
        rest = rest.dropFirst(length)
        return DERValue(tag: tag, content: content, encoded: start[start.startIndex..<rest.startIndex])
    }

    private mutating func readByte() throws -> UInt8 {
        guard let byte = rest.popFirst() else { throw VerificationError("truncated ASN.1 value") }
        return byte
    }

    private mutating func readTag() throws -> DERValue.Tag {
        let first = try readByte()
        guard first >> 6 == 0 || first >> 6 == 2 else { throw VerificationError("unsupported ASN.1 class") }
        var number = Int(first & 0x1F)
        if number == 0x1F {
            number = 0
            var byte: UInt8
            repeat {
                byte = try readByte()
                guard number > 0 || byte != 0x80, number < 1 << 21 else {
                    throw VerificationError("invalid ASN.1 tag")
                }
                number = number << 7 | Int(byte & 0x7F)
            } while byte & 0x80 != 0
            guard number >= 0x1F else { throw VerificationError("invalid ASN.1 tag") }
        }
        return DERValue.Tag(number: number, isContextSpecific: first >> 6 == 2, isConstructed: first & 0x20 != 0)
    }

    private mutating func readLength() throws -> Int {
        let first = try readByte()
        guard first >= 0x80 else { return Int(first) }
        let count = Int(first & 0x7F)
        guard (1...4).contains(count) else { throw VerificationError("invalid ASN.1 length") }
        var length = 0
        for _ in 0..<count { length = length << 8 | Int(try readByte()) }
        guard length >= 0x80, length >> (8 * (count - 1)) != 0 else {
            throw VerificationError("invalid ASN.1 length")
        }
        return length
    }
}
