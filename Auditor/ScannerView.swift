@preconcurrency import AVFoundation
import SwiftUI

/// Scans a single QR code. Reports nothing if the user cancels.
struct ScannerView: View {
    let onScan: (Result<Data, Error>) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var isInterrupted = false

    var body: some View {
        NavigationStack {
            Group {
                if AVCaptureDevice.authorizationStatus(for: .video) == .authorized {
                    if let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back) {
                        CameraView(camera: camera, onScan: onScan)
                            .ignoresSafeArea()
                            .overlay(alignment: .bottom) {
                                Text(isInterrupted
                                    ? "The camera is not available. If another app is on screen, close it."
                                    : "Fill the screen with the QR code shown on the other device.")
                                    .multilineTextAlignment(.center)
                                    .padding()
                                    .background(.regularMaterial, in: .rect(cornerRadius: 16))
                                    .padding()
                            }
                            .onReceive(NotificationCenter.default.publisher(
                                for: AVCaptureSession.wasInterruptedNotification).receive(on: RunLoop.main)
                            ) { _ in isInterrupted = true }
                            .onReceive(NotificationCenter.default.publisher(
                                for: AVCaptureSession.interruptionEndedNotification).receive(on: RunLoop.main)
                            ) { _ in isInterrupted = false }
                    } else {
                        ContentUnavailableView("No camera available", systemImage: "camera")
                    }
                } else {
                    ContentUnavailableView {
                        Label("Camera access is off", systemImage: "camera")
                    } description: {
                        Text("Camera permission is required to scan QR codes.")
                    } actions: {
                        Link("Open Settings", destination: URL(string: UIApplication.openSettingsURLString)!)
                    }
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", systemImage: "xmark") { dismiss() }
                }
            }
        }
    }
}

private struct CameraView: UIViewRepresentable {
    let camera: AVCaptureDevice
    let onScan: (Result<Data, Error>) -> Void

    func makeUIView(context: Context) -> CameraPreview { CameraPreview(camera: camera, onScan: onScan) }
    func updateUIView(_ view: CameraPreview, context: Context) {}
    static func dismantleUIView(_ view: CameraPreview, coordinator: ()) { view.stop() }
}

private final class CameraPreview: UIView, @preconcurrency AVCaptureMetadataOutputObjectsDelegate {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

    private var onScan: ((Result<Data, Error>) -> Void)?
    private var rotation: AVCaptureDevice.RotationCoordinator?
    private var rotationObservation: NSKeyValueObservation?
    // Starting and stopping block, so once configured the session is only used on this queue.
    private nonisolated(unsafe) let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "camera")

    init(camera: AVCaptureDevice, onScan: @escaping (Result<Data, Error>) -> Void) {
        self.onScan = onScan
        super.init(frame: .zero)
        do {
            try configure(camera)
            queue.async { [session] in session.startRunning() }
        } catch {
            // Not during the SwiftUI update that is creating this view.
            DispatchQueue.main.async { self.finish(.failure(error)) }
        }
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    func stop() {
        onScan = nil
        queue.async { [session] in session.stopRunning() }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection
    ) {
        for case let code as AVMetadataMachineReadableCodeObject in objects {
            guard let descriptor = code.descriptor as? CIQRCodeDescriptor,
                  let bytes = try? QRCode.bytes(in: descriptor) else { continue }
            if Auditor.isChallengeMessage(bytes) {
                return finish(.failure(VerificationError("The other device is showing the QR code of an Auditor. Go back in its Auditor app, choose Auditee, and start again.")))
            }
            // Skip codes that are too short to be an attestation, like a sticker that passes through the frame.
            guard bytes.count > Auditor.challengeMessageLength else { continue }
            return finish(.success(bytes))
        }
    }

    private func finish(_ result: Result<Data, Error>) {
        onScan?(result)
        stop()
    }

    private func configure(_ camera: AVCaptureDevice) throws {
        try configureSession(camera)

        // Only now, because committing the session configuration resets the zoom.
        try camera.lockForConfiguration()
        defer { camera.unlockForConfiguration() }
        if camera.isAutoFocusRangeRestrictionSupported { camera.autoFocusRangeRestriction = .near }
        if camera.isFocusModeSupported(.continuousAutoFocus) { camera.focusMode = .continuousAutoFocus }
        camera.videoZoomFactor = Self.zoomFactor(for: camera)
    }

    private func configureSession(_ camera: AVCaptureDevice) throws {
        session.beginConfiguration()
        defer { session.commitConfiguration() }

        let input = try AVCaptureDeviceInput(device: camera)
        let output = AVCaptureMetadataOutput()
        guard session.canAddInput(input), session.canAddOutput(output) else {
            throw VerificationError("The camera cannot be used to scan QR codes.")
        }
        session.addInput(input)
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        // Attestations are close to the largest QR code there is, with modules well under a millimeter.
        if session.canSetSessionPreset(.hd4K3840x2160) { session.sessionPreset = .hd4K3840x2160 }

        let previewLayer = layer as! AVCaptureVideoPreviewLayer
        previewLayer.session = session
        previewLayer.videoGravity = .resizeAspectFill
        let rotation = AVCaptureDevice.RotationCoordinator(device: camera, previewLayer: previewLayer)
        self.rotation = rotation
        rotationObservation = rotation.observe(
            \.videoRotationAngleForHorizonLevelPreview, options: [.initial, .new]
        ) { [weak self] _, change in
            guard let angle = change.newValue else { return }
            MainActor.assumeIsolated { self?.rotatePreview(to: angle) }
        }
    }

    private func rotatePreview(to angle: CGFloat) {
        guard let connection = (layer as! AVCaptureVideoPreviewLayer).connection,
              connection.isVideoRotationAngleSupported(angle) else { return }
        connection.videoRotationAngle = angle
    }

    /// Newer cameras cannot focus close enough for a phone screen to fill the frame, so zoom in to
    /// make up for the distance.
    private static func zoomFactor(for camera: AVCaptureDevice) -> CGFloat {
        guard camera.minimumFocusDistance > 0 else { return 1 }
        let codeWidth = 65.0 // millimeters, on a typical Pixel
        let size = camera.activeFormat.formatDescription.dimensions
        let halfAngle = Double(camera.activeFormat.videoFieldOfView) / 2 * .pi / 180
        // The code has to fit across the short side of the frame, with a margin.
        let shortSide = tan(halfAngle) * Double(size.height) / Double(size.width)
        let fillingDistance = codeWidth / 0.8 / 2 / shortSide
        let zoom = Double(camera.minimumFocusDistance) / fillingDistance
        return min(max(zoom, 1), camera.activeFormat.videoMaxZoomFactor)
    }
}
