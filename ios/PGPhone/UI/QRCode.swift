import AVFoundation
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// A QR code for a text, drawn sharply at full size.
struct QRCodeView: View {
    let text: String

    var body: some View {
        if let image = Self.image(for: text) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .accessibilityLabel(Text(verbatim: text))
        }
    }

    static func image(for text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage,
            let cgImage = CIContext().createCGImage(output, from: output.extent)
        else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

/// The camera that reads a QR code. Calls `onScan` once with the content.
struct QRScannerView: UIViewControllerRepresentable {
    let onScan: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerController {
        let controller = ScannerController()
        controller.onScan = onScan
        return controller
    }

    func updateUIViewController(_ controller: ScannerController, context: Context) {}

    final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var onScan: ((String) -> Void)?
        private let session = AVCaptureSession()
        private var preview: AVCaptureVideoPreviewLayer?
        private var done = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black
            guard let device = AVCaptureDevice.default(for: .video),
                let input = try? AVCaptureDeviceInput(device: device),
                session.canAddInput(input)
            else { return }
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { return }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            output.metadataObjectTypes = [.qr]

            let layer = AVCaptureVideoPreviewLayer(session: session)
            layer.videoGravity = .resizeAspectFill
            view.layer.addSublayer(layer)
            preview = layer
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            preview?.frame = view.bounds
        }

        override func viewWillAppear(_ animated: Bool) {
            super.viewWillAppear(animated)
            let session = session
            DispatchQueue.global(qos: .userInitiated).async { session.startRunning() }
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            let session = session
            DispatchQueue.global(qos: .userInitiated).async { session.stopRunning() }
        }

        nonisolated func metadataOutput(
            _ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard let code = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                let value = code.stringValue
            else { return }
            Task { @MainActor [weak self] in self?.deliver(value) }
        }

        private func deliver(_ value: String) {
            guard !done else { return }
            done = true
            onScan?(value)
        }
    }
}

/// The sheet that scans someone else's fingerprint and compares it with stored keys.
///
/// With `expected` it is compared only with that key. A match sets the verified badge.
struct ScanFingerprintSheet: View {
    @EnvironmentObject private var store: KeyStore
    @Environment(\.dismiss) private var dismiss
    let expected: StoredKey?

    @State private var result: ScanResult?
    @State private var cameraDenied = false

    enum ScanResult: Equatable {
        case match(String)
        case mismatch
        case unknown
        case notFingerprint

        var isMatch: Bool {
            if case .match = self { return true }
            return false
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                if cameraDenied {
                    Text("iPGPhone does not have access to the camera. Allow access under Settings → iPGPhone.")
                        .multilineTextAlignment(.center)
                        .padding()
                } else if let result {
                    resultView(result)
                } else {
                    QRScannerView { scanned in handle(scanned) }
                        .aspectRatio(1, contentMode: .fit)
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                        .padding()
                    Text("Point the camera at the QR code with the fingerprint (OPENPGP4FPR).")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
                Spacer()
            }
            .navigationTitle("Scan fingerprint")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .task {
                switch AVCaptureDevice.authorizationStatus(for: .video) {
                case .notDetermined:
                    cameraDenied = !(await AVCaptureDevice.requestAccess(for: .video))
                case .denied, .restricted:
                    cameraDenied = true
                default:
                    break
                }
            }
        }
    }

    @ViewBuilder private func resultView(_ result: ScanResult) -> some View {
        switch result {
        case .match(let title):
            Label {
                Text("The fingerprint matches “\(title)”. The key is marked as verified.")
            } icon: {
                Image(systemName: "checkmark.seal.fill").foregroundStyle(.green)
            }
            .padding()
        case .mismatch:
            ErrorRow(message: localized("The fingerprint does not match this key. Do not trust the key until you have found out why."))
                .padding()
        case .unknown:
            ErrorRow(message: localized("The fingerprint does not belong to any stored key. Import the key first."))
                .padding()
        case .notFingerprint:
            ErrorRow(message: localized("The QR code does not contain an OpenPGP fingerprint."))
                .padding()
        }
        if !result.isMatch {
            Button("Scan again") { self.result = nil }
        }
    }

    private func handle(_ scanned: String) {
        guard let fingerprint = Fingerprint.fromQR(scanned) else {
            result = .notFingerprint
            Haptics.failure()
            return
        }
        let candidates = expected.map { [$0] } ?? store.keys
        guard let key = Fingerprint.match(fingerprint, in: candidates) else {
            result = expected == nil ? .unknown : .mismatch
            Haptics.failure()
            return
        }
        store.setVerified(key, true)
        result = .match(key.title)
        Haptics.success()
    }
}
