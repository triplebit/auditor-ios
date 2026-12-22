import CoreImage.CIFilterBuiltins

/// Binary QR codes, which the higher level APIs do not handle: scanners return text, and
/// `qrCodeGenerator` leaves out the ECI header that tells Android's decoder not to guess an encoding.
enum QRCode {
    /// Encodes a challenge message, one module per pixel with a quiet zone around it.
    static func image(challengeMessage: Data) -> CGImage? {
        // Version 5 at error correction level M holds 86 bytes.
        let version = 5, capacity = 86
        // ECI mode (0111), ISO-8859-1 (00000001), byte mode (0100), then the length.
        var payload = Data([0x70, 0x14, UInt8(challengeMessage.count)]) + challengeMessage
        payload.append(0) // terminator
        precondition(payload.count <= capacity)
        for index in 0..<(capacity - payload.count) { payload.append(index.isMultiple(of: 2) ? 0xEC : 0x11) }

        guard let descriptor = CIQRCodeDescriptor(
            payload: payload, symbolVersion: version, maskPattern: 0, errorCorrectionLevel: .levelM)
        else { return nil }
        let filter = CIFilter.barcodeGenerator()
        filter.barcodeDescriptor = descriptor
        guard let code = filter.outputImage else { return nil }
        let frame = code.extent.insetBy(dx: -4, dy: -4)
        return CIContext().createCGImage(code.composited(over: CIImage(color: .white).cropped(to: frame)), from: frame)
    }

    /// Reads the bytes of the first byte mode segment. Throws for a code without one. The scanner then
    /// keeps looking, so the user does not see these errors.
    static func bytes(in descriptor: CIQRCodeDescriptor) throws -> Data {
        var bits = BitReader(data: descriptor.errorCorrectedPayload)
        while true {
            switch try bits.read(4) {
            case 0b0111: // ECI. The bytes are wanted as they are, so the encoding does not matter.
                let first = try bits.read(8)
                if first & 0x80 != 0 { _ = try bits.read(first & 0x40 == 0 ? 8 : 16) }
            case 0b0100:
                let count = try bits.read(descriptor.symbolVersion < 10 ? 8 : 16)
                return Data(try (0..<count).map { _ in UInt8(try bits.read(8)) })
            default:
                throw VerificationError("The scanned QR code is not from the Auditor app.")
            }
        }
    }

    private struct BitReader {
        let data: Data
        private var position = 0

        init(data: Data) { self.data = Data(data) }

        mutating func read(_ count: Int) throws -> Int {
            guard position + count <= data.count * 8 else {
                throw VerificationError("The scanned QR code is damaged.")
            }
            defer { position += count }
            return (position..<position + count).reduce(0) { value, bit in
                value << 1 | Int(data[bit / 8] >> (7 - bit % 8) & 1)
            }
        }
    }
}
