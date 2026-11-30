import CoreFoundation
import Foundation

public let hapaKeyHandleMaximumPayloadBytes = 64 * 1024
public let hapaKeyHandleCanonicalSchema = "hapa-canonical-json/v1"
public let hapaDataKeyMaximumPlaintextBytes = 8 * 1024 * 1024

public enum KeyHandleContractError: Error, Equatable, LocalizedError {
    case invalidHandle
    case invalidPurpose
    case invalidIdentifier(String)
    case invalidBase64
    case nonCanonicalPayload
    case payloadTooLarge
    case invalidTimestamp(String)
    case invalidSignature
    case invalidDigest(String)
    case invalidClassification
    case invalidRetention
    case invalidDataLength(String)

    public var errorDescription: String? {
        switch self {
        case .invalidHandle:
            return "invalid Hapa key handle"
        case .invalidPurpose:
            return "invalid key-handle purpose"
        case .invalidIdentifier(let field):
            return "invalid \(field)"
        case .invalidBase64:
            return "canonical_payload_base64 must be valid canonical base64"
        case .nonCanonicalPayload:
            return "payload is not canonical hapa-canonical-json/v1"
        case .payloadTooLarge:
            return "canonical payload exceeds 65536 bytes"
        case .invalidTimestamp(let field):
            return "invalid \(field) timestamp"
        case .invalidSignature:
            return "signature_base64 must encode an Ed25519 signature"
        case .invalidDigest(let field):
            return "invalid \(field) SHA-256 digest"
        case .invalidClassification:
            return "invalid evidence classification"
        case .invalidRetention:
            return "retention_days is outside policy"
        case .invalidDataLength(let field):
            return "invalid \(field) length"
        }
    }
}

public struct KeyHandleCreateRequest: Codable, Equatable {
    public let identity_id: String
    public let purpose: String
    public let label: String

    public init(identity_id: String, purpose: String, label: String = "") {
        self.identity_id = identity_id
        self.purpose = purpose
        self.label = label
    }
}

public struct KeyHandleReferenceRequest: Codable, Equatable {
    public let handle: String

    public init(handle: String) {
        self.handle = handle
    }
}

public struct KeyHandleSignRequest: Codable, Equatable {
    public let handle: String
    public let purpose: String
    public let actor_id: String
    public let request_id: String
    public let canonical_payload_base64: String
    public let expires_at: String?

    public init(
        handle: String,
        purpose: String,
        actor_id: String,
        request_id: String,
        canonical_payload_base64: String,
        expires_at: String? = nil
    ) {
        self.handle = handle
        self.purpose = purpose
        self.actor_id = actor_id
        self.request_id = request_id
        self.canonical_payload_base64 = canonical_payload_base64
        self.expires_at = expires_at
    }
}

public struct KeyHandleVerifyRequest: Codable, Equatable {
    public let handle: String
    public let purpose: String
    public let actor_id: String
    public let request_id: String
    public let issued_at: String
    public let canonical_payload_base64: String
    public let signature_base64: String
    public let expires_at: String?

    public init(
        handle: String,
        purpose: String,
        actor_id: String,
        request_id: String,
        issued_at: String,
        canonical_payload_base64: String,
        signature_base64: String,
        expires_at: String? = nil
    ) {
        self.handle = handle
        self.purpose = purpose
        self.actor_id = actor_id
        self.request_id = request_id
        self.issued_at = issued_at
        self.canonical_payload_base64 = canonical_payload_base64
        self.signature_base64 = signature_base64
        self.expires_at = expires_at
    }
}

public struct DataKeyHandleCreateRequest: Codable, Equatable {
    public let request_id: String
    public let run_id: String
    public let principal_id: String
    public let purpose: String
    public let classification: String
    public let retention_days: Int
    public let label: String

    public init(
        request_id: String,
        run_id: String,
        principal_id: String,
        purpose: String,
        classification: String,
        retention_days: Int,
        label: String = ""
    ) {
        self.request_id = request_id
        self.run_id = run_id
        self.principal_id = principal_id
        self.purpose = purpose
        self.classification = classification
        self.retention_days = retention_days
        self.label = label
    }
}

public struct DataKeyHandleReferenceRequest: Codable, Equatable {
    public let handle: String
    public init(handle: String) { self.handle = handle }
}

public struct DataKeyHandleEncryptRequest: Codable, Equatable {
    public let handle: String
    public let request_id: String
    public let principal_id: String
    public let plaintext_base64: String
    public let plaintext_sha256: String
    public let aad_base64: String

    public init(
        handle: String,
        request_id: String,
        principal_id: String,
        plaintext_base64: String,
        plaintext_sha256: String,
        aad_base64: String
    ) {
        self.handle = handle
        self.request_id = request_id
        self.principal_id = principal_id
        self.plaintext_base64 = plaintext_base64
        self.plaintext_sha256 = plaintext_sha256
        self.aad_base64 = aad_base64
    }
}

public struct DataKeyHandleDecryptRequest: Codable, Equatable {
    public let handle: String
    public let request_id: String
    public let principal_id: String
    public let ciphertext_base64: String
    public let nonce_base64: String
    public let tag_base64: String
    public let plaintext_sha256: String
    public let aad_base64: String

    public init(
        handle: String,
        request_id: String,
        principal_id: String,
        ciphertext_base64: String,
        nonce_base64: String,
        tag_base64: String,
        plaintext_sha256: String,
        aad_base64: String
    ) {
        self.handle = handle
        self.request_id = request_id
        self.principal_id = principal_id
        self.ciphertext_base64 = ciphertext_base64
        self.nonce_base64 = nonce_base64
        self.tag_base64 = tag_base64
        self.plaintext_sha256 = plaintext_sha256
        self.aad_base64 = aad_base64
    }
}

public struct DataKeyHandleDestroyRequest: Codable, Equatable {
    public let handle: String
    public let principal_id: String
    public let request_id: String
    public let reason: String

    public init(handle: String, principal_id: String, request_id: String, reason: String) {
        self.handle = handle
        self.principal_id = principal_id
        self.request_id = request_id
        self.reason = reason
    }
}

public enum KeyHandleContractValidator {
    public static func validate(_ request: KeyHandleCreateRequest) throws {
        try validateIdentifier(request.identity_id, field: "identity_id")
        try validatePurpose(request.purpose)
        if request.label.count > 128 {
            throw KeyHandleContractError.invalidIdentifier("label")
        }
    }

    public static func validate(_ request: KeyHandleReferenceRequest) throws {
        try validateHandle(request.handle)
    }

    public static func validate(_ request: KeyHandleSignRequest) throws {
        try validateHandle(request.handle)
        try validatePurpose(request.purpose)
        try validateIdentifier(request.actor_id, field: "actor_id")
        try validateIdentifier(request.request_id, field: "request_id")
        _ = try decodeCanonicalPayload(request.canonical_payload_base64)
        if let expiresAt = request.expires_at {
            try validateTimestamp(expiresAt, field: "expires_at")
        }
    }

    public static func validate(_ request: KeyHandleVerifyRequest) throws {
        try validateHandle(request.handle)
        try validatePurpose(request.purpose)
        try validateIdentifier(request.actor_id, field: "actor_id")
        try validateIdentifier(request.request_id, field: "request_id")
        try validateTimestamp(request.issued_at, field: "issued_at")
        if let expiresAt = request.expires_at {
            try validateTimestamp(expiresAt, field: "expires_at")
        }
        _ = try decodeCanonicalPayload(request.canonical_payload_base64)
        guard let signature = Data(base64Encoded: request.signature_base64), signature.count == 64 else {
            throw KeyHandleContractError.invalidSignature
        }
    }

    public static func validate(_ request: DataKeyHandleCreateRequest) throws {
        try validateIdentifier(request.request_id, field: "request_id")
        try validateIdentifier(request.run_id, field: "run_id")
        try validateIdentifier(request.principal_id, field: "principal_id")
        try validatePurpose(request.purpose)
        guard ["internal", "confidential", "restricted"].contains(request.classification) else {
            throw KeyHandleContractError.invalidClassification
        }
        guard (1...3650).contains(request.retention_days) else {
            throw KeyHandleContractError.invalidRetention
        }
        guard request.label == request.label.trimmingCharacters(in: .whitespacesAndNewlines),
              request.label.count <= 128 else {
            throw KeyHandleContractError.invalidIdentifier("label")
        }
    }

    public static func validate(_ request: DataKeyHandleReferenceRequest) throws {
        try validateDataKeyHandle(request.handle)
    }

    public static func validate(_ request: DataKeyHandleEncryptRequest) throws {
        try validateDataKeyHandle(request.handle)
        try validateIdentifier(request.request_id, field: "request_id")
        try validateIdentifier(request.principal_id, field: "principal_id")
        let plaintext = try decodeCanonicalBase64(
            request.plaintext_base64,
            field: "plaintext_base64",
            maximum: hapaDataKeyMaximumPlaintextBytes
        )
        guard !plaintext.isEmpty else {
            throw KeyHandleContractError.invalidDataLength("plaintext_base64")
        }
        try validateSHA256(request.plaintext_sha256, field: "plaintext_sha256")
        let actualDigest = CryptoCore.sha256(data: plaintext)
            .map { String(format: "%02x", $0) }
            .joined()
        guard actualDigest == request.plaintext_sha256 else {
            throw KeyHandleContractError.invalidDigest("plaintext_sha256")
        }
        _ = try decodeCanonicalPayload(request.aad_base64)
    }

    public static func validate(_ request: DataKeyHandleDecryptRequest) throws {
        try validateDataKeyHandle(request.handle)
        try validateIdentifier(request.request_id, field: "request_id")
        try validateIdentifier(request.principal_id, field: "principal_id")
        _ = try decodeCanonicalBase64(
            request.ciphertext_base64,
            field: "ciphertext_base64",
            maximum: hapaDataKeyMaximumPlaintextBytes
        )
        let nonce = try decodeCanonicalBase64(request.nonce_base64, field: "nonce_base64", maximum: 12)
        let tag = try decodeCanonicalBase64(request.tag_base64, field: "tag_base64", maximum: 16)
        guard nonce.count == 12 else {
            throw KeyHandleContractError.invalidDataLength("nonce_base64")
        }
        guard tag.count == 16 else {
            throw KeyHandleContractError.invalidDataLength("tag_base64")
        }
        try validateSHA256(request.plaintext_sha256, field: "plaintext_sha256")
        _ = try decodeCanonicalPayload(request.aad_base64)
    }

    public static func validate(_ request: DataKeyHandleDestroyRequest) throws {
        try validateDataKeyHandle(request.handle)
        try validateIdentifier(request.principal_id, field: "principal_id")
        try validateIdentifier(request.request_id, field: "request_id")
        guard request.reason == request.reason.trimmingCharacters(in: .whitespacesAndNewlines),
              !request.reason.isEmpty,
              request.reason.count <= 160 else {
            throw KeyHandleContractError.invalidIdentifier("reason")
        }
    }

    public static func validateHandle(_ handle: String) throws {
        guard handle.hasPrefix("hapa-key:") else {
            throw KeyHandleContractError.invalidHandle
        }
        let suffix = String(handle.dropFirst("hapa-key:".count))
        let lowercaseHex = CharacterSet(charactersIn: "0123456789abcdef")
        guard suffix.count == 32,
              suffix.unicodeScalars.allSatisfy({ lowercaseHex.contains($0) }) else {
            throw KeyHandleContractError.invalidHandle
        }
    }

    public static func validateDataKeyHandle(_ handle: String) throws {
        guard handle.hasPrefix("hapa-data-key:") else {
            throw KeyHandleContractError.invalidHandle
        }
        let suffix = String(handle.dropFirst("hapa-data-key:".count))
        let lowercaseHex = CharacterSet(charactersIn: "0123456789abcdef")
        guard suffix.count == 32,
              suffix.unicodeScalars.allSatisfy({ lowercaseHex.contains($0) }) else {
            throw KeyHandleContractError.invalidHandle
        }
    }

    public static func decodeCanonicalPayload(_ encoded: String) throws -> Data {
        guard let data = Data(base64Encoded: encoded),
              data.base64EncodedString() == encoded else {
            throw KeyHandleContractError.invalidBase64
        }
        guard !data.isEmpty else {
            throw KeyHandleContractError.nonCanonicalPayload
        }
        guard data.count <= hapaKeyHandleMaximumPayloadBytes else {
            throw KeyHandleContractError.payloadTooLarge
        }
        let object: Any
        do {
            object = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw KeyHandleContractError.nonCanonicalPayload
        }
        guard object is [String: Any] else {
            throw KeyHandleContractError.nonCanonicalPayload
        }
        try validateJSONValue(object, depth: 0)
        let canonical: Data
        do {
            canonical = try JSONSerialization.data(
                withJSONObject: object,
                options: [.sortedKeys, .withoutEscapingSlashes]
            )
        } catch {
            throw KeyHandleContractError.nonCanonicalPayload
        }
        guard canonical == data else {
            throw KeyHandleContractError.nonCanonicalPayload
        }
        return data
    }

    private static func decodeCanonicalBase64(
        _ encoded: String, field: String, maximum: Int
    ) throws -> Data {
        guard let data = Data(base64Encoded: encoded),
              data.base64EncodedString() == encoded else {
            throw KeyHandleContractError.invalidBase64
        }
        guard data.count <= maximum else {
            throw KeyHandleContractError.payloadTooLarge
        }
        return data
    }

    private static func validateSHA256(_ value: String, field: String) throws {
        let lowercaseHex = CharacterSet(charactersIn: "0123456789abcdef")
        guard value.count == 64,
              value == value.lowercased(),
              value.unicodeScalars.allSatisfy({ lowercaseHex.contains($0) }) else {
            throw KeyHandleContractError.invalidDigest(field)
        }
    }

    private static func validateIdentifier(_ value: String, field: String) throws {
        guard (2...128).contains(value.count),
              (value.first?.isLetter == true || value.first?.isNumber == true) else {
            throw KeyHandleContractError.invalidIdentifier(field)
        }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:@/-")
        guard value.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            throw KeyHandleContractError.invalidIdentifier(field)
        }
    }

    private static func validatePurpose(_ value: String) throws {
        guard (3...128).contains(value.count), value == value.lowercased() else {
            throw KeyHandleContractError.invalidPurpose
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789._:/-")
        guard (value.first?.isLetter == true || value.first?.isNumber == true),
              value.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            throw KeyHandleContractError.invalidPurpose
        }
    }

    private static func validateTimestamp(_ value: String, field: String) throws {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if formatter.date(from: value) != nil {
            return
        }
        formatter.formatOptions = [.withInternetDateTime]
        guard formatter.date(from: value) != nil else {
            throw KeyHandleContractError.invalidTimestamp(field)
        }
    }

    private static func validateJSONValue(_ value: Any, depth: Int) throws {
        guard depth <= 32 else {
            throw KeyHandleContractError.nonCanonicalPayload
        }
        if value is NSNull || value is String {
            return
        }
        if let number = value as? NSNumber {
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                return
            }
            let type = String(cString: number.objCType)
            guard !["f", "d"].contains(type) else {
                throw KeyHandleContractError.nonCanonicalPayload
            }
            return
        }
        if let array = value as? [Any] {
            for item in array {
                try validateJSONValue(item, depth: depth + 1)
            }
            return
        }
        if let dictionary = value as? [String: Any] {
            for item in dictionary.values {
                try validateJSONValue(item, depth: depth + 1)
            }
            return
        }
        throw KeyHandleContractError.nonCanonicalPayload
    }
}
