import Foundation

/// A successful verification, with the sections and wording of the Android Auditor's result screen.
///
/// Upstream: `appendVerifiedInformation` and the end of `verify`, with the text in `strings.xml`.
struct Report {
    struct Section: Identifiable {
        let title: String
        var rows: [Row]
        var id: String { title }
    }

    struct Row: Identifiable, Hashable {
        let label: String
        let value: String
        var id: String { label }
    }

    /// Whether the device proved it is the one paired with earlier, rather than being paired now.
    let isStrong: Bool
    /// What is different from the last verification. Empty if that is not known.
    let changes: [Row]
    let sections: [Section]

    init(
        identity: String, device: VerifiedDevice, osState: OSState,
        history: (first: Date, last: Date, stateRows: [Row]?)?
    ) {
        isStrong = history != nil
        let versionRows = Self.versionRows(
            osVersion: device.osVersion, osPatchLevel: device.osPatchLevel,
            vendorPatchLevel: device.vendorPatchLevel, bootPatchLevel: device.bootPatchLevel)
        let osRows = Self.osRows(
            appVersion: device.appVersion, appVariant: device.appVariant,
            hasPogoPins: device.model.hasPogoPins, osState)
        changes = history?.stateRows.map { Self.changes(from: $0, to: versionRows + osRows) } ?? []
        var sections = [
            Section(title: "Hardware verified information", rows: Self.hardwareRows(identity, device, versionRows)),
            Section(title: "Information provided by the verified OS", rows: osRows),
        ]
        if let history {
            sections.append(Section(title: "Attestation history", rows: [
                Row(label: "First verified", value: Self.dateText(history.first)),
                Row(label: "Last verified", value: Self.dateText(history.last)),
            ]))
        }
        self.sections = sections
    }

    /// The rows that are compared between verifications. The boot hash is left out because it is
    /// different for every OS build.
    static func stateRows(
        osVersion: Int, osPatchLevel: Int, vendorPatchLevel: Int, bootPatchLevel: Int,
        appVersion: Int, appVariant: VerifiedDevice.AppVariant, hasPogoPins: Bool, osState: OSState
    ) -> [Row] {
        versionRows(
            osVersion: osVersion, osPatchLevel: osPatchLevel,
            vendorPatchLevel: vendorPatchLevel, bootPatchLevel: bootPatchLevel)
            + osRows(appVersion: appVersion, appVariant: appVariant, hasPogoPins: hasPogoPins, osState)
    }

    private static func changes(from old: [Row], to new: [Row]) -> [Row] {
        // A row is missing when the OS does not report that setting.
        let removed = old.filter { row in !new.contains { $0.label == row.label } }
        return (new + removed).compactMap { row in
            let before = old.first { $0.label == row.label }?.value ?? "not reported"
            let after = new.first { $0.label == row.label }?.value ?? "not reported"
            return before == after ? nil : Row(label: row.label, value: "\(before) → \(after)")
        }
    }

    private static func versionRows(
        osVersion: Int, osPatchLevel: Int, vendorPatchLevel: Int, bootPatchLevel: Int
    ) -> [Row] {
        [
            Row(label: "Pinned OS version", value: osVersionText(osVersion)),
            Row(label: "Pinned OS patch level", value: patchLevel(osPatchLevel)),
            Row(label: "Pinned vendor patch level", value: patchLevel(vendorPatchLevel)),
            Row(label: "Pinned boot patch level", value: patchLevel(bootPatchLevel)),
        ]
    }

    private static func hardwareRows(_ identity: String, _ device: VerifiedDevice, _ versionRows: [Row]) -> [Row] {
        [
            Row(label: "Pinned device", value: device.model.name),
            Row(label: "Pinned OS", value: "\(device.model.os) (unmodified official release)"),
        ] + versionRows + [
            Row(label: "Pinned security level",
                value: "High — StrongBox Hardware Security Module (HSM) with pairing specific attest key"),
            Row(label: "Pairing identity (hash of pinned hardware-backed key)",
                value: identityText(identity)),
            Row(label: "Pinned verified boot key hash", value: device.verifiedBootKey),
            Row(label: "Verified boot hash", value: device.verifiedBootHash),
        ]
    }

    private static func osRows(
        appVersion: Int, appVariant: VerifiedDevice.AppVariant, hasPogoPins: Bool, _ state: OSState
    ) -> [Row] {
        func flag(_ label: String, _ flag: OSState.Flags) -> Row {
            Row(label: label, value: yesNo(state.flags.contains(flag)))
        }
        let admin = if state.flags.contains(.deviceAdminNonSystem) {
            "yes, with non-system apps"
        } else if state.flags.contains(.deviceAdmin) {
            "yes, but only system apps"
        } else {
            "no"
        }
        var rows = [
            Row(label: "Pinned Auditor app version", value: "\(appVersion)"),
            Row(label: "Pinned Auditor app variant",
                value: "Release build signed by \(appVariant == .release ? "GrapheneOS" : "Play Store")"),
            flag("User profile secure", .userProfileSecure),
            flag("Enrolled biometrics", .enrolledBiometrics),
            flag("Accessibility service(s) enabled", .accessibility),
            Row(label: "Device administrator(s) enabled", value: admin),
            flag("Android Debug Bridge enabled", .adbEnabled),
            flag("Add users from lock screen", .addUsersWhenLocked),
        ]
        switch state.oemUnlockAllowed {
        case 0, 1: rows.append(Row(label: "OEM unlocking allowed", value: yesNo(state.oemUnlockAllowed == 1)))
        case -2: rows.append(Row(label: "OEM unlocking allowed", value: "Invalid"))
        default: break
        }
        rows.append(flag("Main user account", .systemUser))
        if let mode = portSecurityMode(state.portSecurityMode, hasPogoPins: hasPogoPins) {
            rows.append(Row(
                label: hasPogoPins
                    ? "USB-C port and pogo pins security mode" : "USB-C port security mode",
                value: mode))
        }
        switch state.autoRebootSeconds {
        case 20...:
            rows.append(Row(
                label: "Auto reboot timeout",
                value: Duration.seconds(state.autoRebootSeconds)
                    .formatted(.units(allowed: [.hours, .minutes, .seconds], width: .wide))))
        case 0: rows.append(Row(label: "Auto reboot timeout", value: "Off"))
        case -2: rows.append(Row(label: "Auto reboot timeout", value: "Invalid"))
        default: break
        }
        switch state.userCount {
        case 1...: rows.append(Row(label: "User count", value: "\(state.userCount)"))
        case -2: rows.append(Row(label: "User count", value: "Invalid"))
        default: break
        }
        return rows
    }

    private static func portSecurityMode(_ mode: Int8, hasPogoPins: Bool) -> String? {
        switch mode {
        case 0: hasPogoPins ? "USB-C port off, pogo pins used only for charging" : "Off"
        case 1: "Charging-only"
        case 2: "Charging-only when locked"
        case 3: "Charging-only when locked, except before first unlock"
        case 4: "On"
        case 5...: "Unknown (\(mode))"
        case -2: "Invalid"
        default: nil
        }
    }

    private static func yesNo(_ value: Bool) -> String { value ? "yes" : "no" }

    static func dateText(_ date: Date) -> String { date.formatted(date: .long, time: .standard) }

    static func identityText(_ identity: String) -> String {
        stride(from: 0, to: identity.count, by: 4)
            .map { identity.dropFirst($0).prefix(4) }.joined(separator: "-")
    }

    static func osVersionText(_ version: Int) -> String {
        "\(version / 10000).\(version / 100 % 100).\(version % 100)"
    }

    static func patchLevel(_ level: Int) -> String {
        let digits = String(level)
        return [digits.prefix(4), digits.dropFirst(4).prefix(2), digits.dropFirst(6).prefix(2)]
            .filter { !$0.isEmpty }.joined(separator: "-")
    }
}

/// What is on record about a device. It says nothing about the device's state now.
struct PairedDevice: Identifiable, Hashable {
    /// The pairing identity, which a verification of this device also shows.
    let id: String
    let name: String
    let rows: [Report.Row]
}
