import Foundation

struct MobileEnrollmentBundle: Decodable {
    let private_key_b64: String
    let enrollment: MobileEnrollmentRequestDto
    let qr_svg: String
}

struct MobileEnrollmentRequestDto: Codable {
    let device_id: String
    let label: String
    let kind: String
    let public_key_b64: String
    let verification_code: String
}

final class WirePassFfiBridge {
    private func consume<T: Decodable>(_ ptr: UnsafeMutablePointer<CChar>?, freeFn: (UnsafeMutablePointer<CChar>?) -> Void) throws -> T {
        guard let ptr else {
            throw NSError(domain: "wire-pass-ffi", code: -1)
        }
        defer { freeFn(ptr) }
        let raw = String(cString: ptr)
        guard let data = raw.data(using: .utf8) else {
            throw NSError(domain: "wire-pass-ffi", code: -2)
        }
        let envelope = try JSONDecoder().decode(FfiEnvelope<T>.self, from: data)
        if envelope.ok, let value = envelope.data {
            return value
        }
        throw NSError(
            domain: "wire-pass-ffi",
            code: -3,
            userInfo: [NSLocalizedDescriptionKey: envelope.error ?? "FFI error"]
        )
    }

    func decodeJsonEnvelope<T: Decodable>(_ json: String) throws -> T {
        guard let data = json.data(using: .utf8) else {
            throw NSError(domain: "wire-pass-ffi", code: -2)
        }
        let envelope = try JSONDecoder().decode(FfiEnvelope<T>.self, from: data)
        if envelope.ok, let value = envelope.data {
            return value
        }
        throw NSError(
            domain: "wire-pass-ffi",
            code: -3,
            userInfo: [NSLocalizedDescriptionKey: envelope.error ?? "FFI error"]
        )
    }

    func consumeRawPointer<T: Decodable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        freeFn: (UnsafeMutablePointer<CChar>?) -> Void
    ) throws -> T {
        try consume(ptr, freeFn: freeFn)
    }
}
