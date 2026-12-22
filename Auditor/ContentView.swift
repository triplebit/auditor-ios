import AVFoundation
import SwiftUI

struct ContentView: View {
    private enum Stage {
        case start
        case challenge(Data)
        case verified(Report)
        case failed(title: String, message: String)
    }

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var stage = Stage.start
    @State private var isScanning = false
    @State private var isConfirmingClear = false
    @State private var pairedDevices: [PairedDevice]?

    var body: some View {
        NavigationStack {
            Group {
                switch stage {
                case .start: StartView(start: start)
                case .challenge(let message): ChallengeView(message: message) { isScanning = true }
                case .verified(let report): ReportView(report: report)
                case .failed(let title, let message): FailureView(title: title, message: message)
                }
            }
            .navigationTitle("Auditor")
            .navigationBarTitleDisplayMode(.inline)
            .navigationDestination(item: $pairedDevices) { PairedDevicesView(devices: $0) }
            .toolbar {
                if case .start = stage {
                    ToolbarItem(placement: .primaryAction) {
                        Menu("More", systemImage: "ellipsis") {
                            Button("Paired devices") {
                                attempt("Error reading the paired devices") { pairedDevices = try Auditor.live().pairedDevices() }
                            }
                            Link("Help", destination: URL(string: "https://www.triplebit.org/projects/auditor-ios/#verifying-a-device")!)
                            Link("Privacy policy", destination: URL(string: "https://www.triplebit.org/projects/auditor-ios/privacy/")!)
                            Button("Clear Auditor pairings", role: .destructive) { isConfirmingClear = true }
                        }
                    }
                } else {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close", systemImage: "xmark") { stage = .start }
                    }
                }
            }
        }
        .fullScreenCover(isPresented: $isScanning) {
            ScannerView { result in
                isScanning = false
                finish(result)
            }
        }
        // The system keeps sliding the scanner over the whole screen even with Reduce Motion.
        .transaction(value: isScanning) { if reduceMotion { $0.disablesAnimations = true } }
        .alert("Clear Auditor pairings?", isPresented: $isConfirmingClear) {
            Button("Clear", role: .destructive) { attempt("Error clearing the pairings") { try Auditor.live().clearPairings() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This device will forget every device it has verified. They will have to be paired again.")
        }
    }

    private func start() {
        Task {
            // The other device pairs as soon as it scans the challenge, so make sure beforehand that
            // its answer can be scanned. The scanner explains what to do when access is denied.
            guard await AVCaptureDevice.requestAccess(for: .video) else {
                isScanning = true
                return
            }
            attempt("Error starting the verification") { stage = .challenge(try Auditor.live().challengeMessage()) }
        }
    }

    private func finish(_ scan: Result<Data, Error>) {
        guard case .challenge(let challengeMessage) = stage else { return }
        attempt("Error encountered verifying attestation") {
            stage = .verified(try Auditor.live().verify(scan.get(), challengeMessage: challengeMessage))
        }
    }

    private func attempt(_ failureTitle: String, _ action: () throws -> Void) {
        do { try action() } catch { stage = .failed(title: failureTitle, message: error.localizedDescription) }
    }
}

private struct StartView: View {
    let start: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Image(systemName: "shield.pattern.checkered")
                    .font(.system(size: 64))
                    .foregroundStyle(.tint)
                    .frame(maxWidth: .infinity)
                    .accessibilityHidden(true)
                Text("Verify the hardware and operating system of a supported Google Pixel, running GrapheneOS or the stock OS.")
                    .font(.headline)
                Text("Open the Auditor app on the Pixel and choose **Auditee**. The two devices exchange data by scanning each other's QR codes.")
                Text("The first verification pairs the devices. Later verifications confirm that it is still the same device, and that it has not been downgraded.")
                Text("This is an unofficial app based on the GrapheneOS Auditor. It is not made or endorsed by GrapheneOS.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding()
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
        }
        .safeAreaBar(edge: .bottom) { PrimaryButton(title: "Verify a device", action: start) }
    }
}

private struct ChallengeView: View {
    let message: Data
    let scan: () -> Void

    var body: some View {
        ViewThatFits(in: .vertical) {
            VStack(spacing: 24) { code.frame(minHeight: 260); instructions }
            // Large text scrolls, so that the code always fits. Beside the code only where it is not tall enough.
            VStack(spacing: 24) { code; scrollingInstructions.frame(idealHeight: 100) }
            HStack(spacing: 24) { code; scrollingInstructions }
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .safeAreaBar(edge: .bottom) { PrimaryButton(title: "Scan the other device's QR code", action: scan) }
    }

    @ViewBuilder private var code: some View {
        if let image = QRCode.image(challengeMessage: message) {
            // Tapping the code continues, like in the Android app.
            Button(action: scan) {
                Image(image, scale: 1, label: Text("QR code"))
                    .interpolation(.none)
                    .resizable()
                    .aspectRatio(1, contentMode: .fit)
                    .frame(maxWidth: 480)
            }
            .buttonStyle(.plain)
            .accessibilityIgnoresInvertColors()
            .accessibilityHint("Scans the other device's QR code")
        } else {
            ContentUnavailableView("Failed to create the QR code", systemImage: "qrcode")
        }
    }

    private var scrollingInstructions: some View {
        ScrollView { instructions }.defaultScrollAnchor(.center, for: .alignment)
    }

    private var instructions: some View {
        Text("Scan this QR code with the other device. It will then show a QR code of its own for you to scan.")
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: 480)
    }
}

private struct ReportView: View {
    let report: Report

    var body: some View {
        List {
            Section {
                Label(
                    report.isStrong
                        ? "Successfully performed strong paired verification and identity confirmation."
                        : "Successfully performed basic initial verification and pairing.",
                    systemImage: report.isStrong ? "checkmark.shield.fill" : "link.circle.fill")
                .font(.headline)
                .foregroundStyle(report.isStrong ? .green : .orange)
            }
            if !report.changes.isEmpty {
                Section("Since the last verification") {
                    ForEach(report.changes) { RowView(row: $0).bold() }
                }
            }
            ForEach(report.sections) { section in
                Section(section.title) {
                    ForEach(section.rows) { RowView(row: $0) }
                }
            }
        }
    }
}

private struct RowView: View {
    let row: Report.Row

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            // Unlike .secondary in a list, this color follows Increase Contrast.
            Text(row.label).font(.caption).foregroundStyle(Color.secondary)
            Text(row.value).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct PairedDevicesView: View {
    let devices: [PairedDevice]

    var body: some View {
        List {
            if !devices.isEmpty {
                Section {
                    Text("This is what each device proved when it was last verified. It may have changed since. Verify it again to find out.")
                        .foregroundStyle(Color.secondary)
                }
            }
            ForEach(devices) { device in
                Section(device.name) {
                    ForEach(device.rows) { RowView(row: $0) }
                }
            }
        }
        .overlay {
            if devices.isEmpty {
                ContentUnavailableView(
                    "No paired devices", systemImage: "link",
                    description: Text("Devices appear here after their first verification."))
            }
        }
        .navigationTitle("Paired devices")
    }
}

private struct FailureView: View {
    let title: String
    let message: String

    var body: some View {
        List {
            Section {
                Label(title, systemImage: "xmark.shield.fill")
                    .font(.headline)
                    .foregroundStyle(.red)
                Text(message).textSelection(.enabled)
            }
        }
    }
}

private struct PrimaryButton: View {
    let title: LocalizedStringKey
    let action: () -> Void

    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        Button(action: action) { Text(title).frame(maxWidth: .infinity) }
            .buttonStyle(.borderedProminent)
            // In dark mode, Increase Contrast makes the default tint too light for the white title.
            .tint(contrast == .increased ? Color(red: 0, green: 0.38, blue: 0.82) : nil)
            .controlSize(.large)
            .frame(maxWidth: 480)
            .padding()
    }
}
