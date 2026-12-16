import Foundation

struct KdbxCompositeResult: Decodable {
    let composite_key_b64: String
}

struct KdbxEntrySummary: Decodable, Identifiable {
    let id: String
    let title: String
    let username: String
    let url: String
    let group: String
    let has_totp: Bool
}

struct KdbxEntrySecret: Decodable {
    let id: String
    let group: String
    let title: String
    let username: String
    let password: String
    let url: String
    let notes: String
    let totp: String?
}

final class WirePassFfiBridge {
    private func consume<T: Decodable>(
        _ ptr: UnsafeMutablePointer<CChar>?,
        freeFn: (UnsafeMutablePointer<CChar>?) -> Void
    ) throws -> T {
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
