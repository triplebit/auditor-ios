import Foundation

/// Android's key attestation certificate extension.
///
/// https://source.android.com/docs/security/features/keystore/attestation#schema
///
/// Upstream: the `attestation` package, which has the numbers in this file in `Constants.java`.
struct KeyDescription {
    /// 1.3.6.1.4.1.11129.2.1.17
    static let oid: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x01, 0x11]

    /// Upstream: `KM_SECURITY_LEVEL_*`.
    enum SecurityLevel: Int { case software = 0, trustedEnvironment = 1, strongBox = 2 }

    let attestationVersion: Int
    let attestationSecurityLevel: SecurityLevel
    let keyMintVersion: Int
    let keyMintSecurityLevel: SecurityLevel
    let challenge: Data
    let softwareEnforced: AuthorizationList
    /// Upstream: `teeEnforced`, the schema's older name for it.
    let hardwareEnforced: AuthorizationList

    init(_ encoded: ArraySlice<UInt8>) throws {
        let fields = try DERReader.single(encoded).children(.sequence)
        guard fields.count >= 8 else { throw VerificationError("malformed attestation extension") }
        attestationVersion = try fields[0].integer()
        attestationSecurityLevel = try Self.securityLevel(fields[1])
        keyMintVersion = try fields[2].integer()
        keyMintSecurityLevel = try Self.securityLevel(fields[3])
        challenge = Data(try fields[4].contents(.octetString))
        // Field 5 is a unique ID, which is not used.
        softwareEnforced = try AuthorizationList(fields[6])
        hardwareEnforced = try AuthorizationList(fields[7])
    }

    private static func securityLevel(_ value: DERValue) throws -> SecurityLevel {
        guard let level = SecurityLevel(rawValue: try value.integer()) else {
            throw VerificationError("invalid security level")
        }
        return level
    }
}

/// The authorizations Auditor checks. Others are ignored.
struct AuthorizationList {
    static let purposeSign = 2, purposeVerify = 3, purposeAttestKey = 7
    static let originGenerated = 0

    let purposes: Set<Int>
    let allApplications: Bool
    let origin: Int?
    let rootOfTrust: RootOfTrust?
    let osVersion: Int?
    let osPatchLevel: Int?
    let applicationID: ApplicationID?
    let vendorPatchLevel: Int?
    let bootPatchLevel: Int?

    init(_ value: DERValue) throws {
        var entries: [Int: DERValue] = [:]
        for entry in try value.children(.sequence) {
            entries[entry.tag.number] = try DERReader.single(entry.contents(.explicit(entry.tag.number)))
        }
        // Upstream: `KM_TAG_*`.
        purposes = Set(try entries[1]?.children(.set).map { try $0.integer() } ?? []) // PURPOSE
        allApplications = entries[600] != nil // ALL_APPLICATIONS
        origin = try entries[702]?.integer() // ORIGIN
        rootOfTrust = try entries[704].map(RootOfTrust.init) // ROOT_OF_TRUST
        osVersion = try entries[705]?.integer() // OS_VERSION
        osPatchLevel = try entries[706]?.integer() // OS_PATCH_LEVEL
        applicationID = try entries[709].map(ApplicationID.init) // ATTESTATION_APPLICATION_ID
        vendorPatchLevel = try entries[718]?.integer() // VENDOR_PATCH_LEVEL
        bootPatchLevel = try entries[719]?.integer() // BOOT_PATCH_LEVEL
    }
}

struct RootOfTrust {
    /// Upstream: `KM_VERIFIED_BOOT_STATE_*`.
    enum BootState: Int { case verified = 0, selfSigned = 1, unverified = 2, failed = 3 }

    let verifiedBootKey: Data
    let isDeviceLocked: Bool
    let bootState: BootState
    let verifiedBootHash: Data

    init(_ value: DERValue) throws {
        let fields = try value.children(.sequence)
        guard fields.count >= 4 else { throw VerificationError("malformed root of trust") }
        verifiedBootKey = Data(try fields[0].contents(.octetString))
        isDeviceLocked = try fields[1].boolean()
        guard let state = BootState(rawValue: try fields[2].integer()) else {
            throw VerificationError("invalid verified boot state")
        }
        bootState = state
        verifiedBootHash = Data(try fields[3].contents(.octetString))
    }
}

/// The app that owns the key, as identified by the verified OS.
struct ApplicationID: Equatable {
    struct Package: Equatable {
        let name: String
        let version: Int
    }

    let packages: [Package]
    let signatureDigests: [Data]

    init(_ value: DERValue) throws {
        let fields = try DERReader.single(value.contents(.octetString)).children(.sequence)
        guard fields.count >= 2 else { throw VerificationError("malformed application ID") }
        packages = try fields[0].children(.set).map {
            let package = try $0.children(.sequence)
            guard package.count >= 2 else { throw VerificationError("malformed application ID") }
            return Package(
                name: String(decoding: try package[0].contents(.octetString), as: UTF8.self),
                version: try package[1].integer())
        }
        signatureDigests = try fields[1].children(.set).map { Data(try $0.contents(.octetString)) }
    }
}
