import CoreImage.CIFilterBuiltins
import SwiftUI

/// A QR code for a text, drawn sharply at full size.
struct QRCodeView: View {
    let text: String

    var body: some View {
        if let image = Self.image(for: text) {
            Image(image, scale: 1, label: Text(verbatim: text))
                .interpolation(.none)
                .resizable()
                .scaledToFit()
        }
    }

    static func image(for text: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        return CIContext().createCGImage(output, from: output.extent)
    }
}
