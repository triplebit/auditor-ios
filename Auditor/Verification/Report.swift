import Foundation

/// A successful verification, laid out like the Android Auditor's result screen.
struct Report {
    struct Section: Identifiable {
        let title: String
        var rows: [Row]
        var id: String { title }
    }

    struct Row: Identifiable {
        let label: String
        let value: String
        var id: String { label }
    }

    /// Whether the device proved it is the one paired with earlier, rather than being paired now.
    let isStrong: Bool
    let sections: [Section]

    init(identity: String, device: VerifiedDevice, osState: OSState, history: (first: Date, last: Date)?) {
        isStrong = history != nil
        var sections = [
            Section(title: "Hardware verified information", rows: Self.hardwareRows(identity, device)),
            Section(title: "Information provided by the verified OS", rows: Self.osRows(device, osState)),
        ]
        if let history {
            sections.append(Section(title: "Attestation history", rows: [
                Row(label: "First verified", value: history.first.formatted(date: .long, time: .standard)),
                Row(label: "Last verified", value: history.last.formatted(date: .long, time: .standard)),
            ]))
        }
        self.sections = sections
    }

    private static func hardwareRows(_ identity: String, _ device: VerifiedDevice) -> [Row] {
        let version = device.osVersion
        return [
            Row(label: "Pinned device", value: device.model.name),
            Row(label: "Pinned OS", value: "\(device.model.os) (unmodified official release)"),
            Row(label: "Pinned OS version", value: "\(version / 10000).\(version / 100 % 100).\(version % 100)"),
            Row(label: "Pinned OS patch level", value: patchLevel(device.osPatchLevel)),
            Row(label: "Pinned vendor patch level", value: patchLevel(device.vendorPatchLevel)),
            Row(label: "Pinned boot patch level", value: patchLevel(device.bootPatchLevel)),
            Row(label: "Pinned security level",
                value: "High — StrongBox Hardware Security Module (HSM) with pairing specific attest key"),
            Row(label: "Pairing identity (hash of pinned hardware-backed key)",
                value: stride(from: 0, to: identity.count, by: 4)
                    .map { identity.dropFirst($0).prefix(4) }.joined(separator: "-")),
            Row(label: "Pinned verified boot key hash", value: device.verifiedBootKey),
            Row(label: "Verified boot hash", value: device.verifiedBootHash),
        ]
    }

    private static func osRows(_ device: VerifiedDevice, _ state: OSState) -> [Row] {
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
            Row(label: "Pinned Auditor app version", value: "\(device.appVersion)"),
            Row(label: "Pinned Auditor app variant",
                value: "Release build signed by \(device.appVariant == .release ? "GrapheneOS" : "Play Store")"),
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
        if let mode = portSecurityMode(state.portSecurityMode, hasPogoPins: device.model.hasPogoPins) {
            rows.append(Row(
                label: device.model.hasPogoPins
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

    private static func patchLevel(_ level: Int) -> String {
        let digits = String(level)
        return [digits.prefix(4), digits.dropFirst(4).prefix(2), digits.dropFirst(6).prefix(2)]
            .filter { !$0.isEmpty }.joined(separator: "-")
    }
}
