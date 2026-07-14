import Foundation
import HapaCrypto
import Hummingbird

let hapaCryptoMaximumRequestBodyBytes = 12 * 1024 * 1024

struct StrictRequestDecoder: RequestDecoder {
    func decode<T: Decodable>(
        _ type: T.Type,
        from request: Request,
        context: some RequestContext
    ) async throws -> T {
        guard let contentType = request.headers[.contentType],
              contentType.split(separator: ";", maxSplits: 1)[0]
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased() == "application/json" else {
            throw HTTPError(.unsupportedMediaType, message: "Content-Type must be application/json")
        }

        let buffer = try await request.body.collect(upTo: context.maxUploadSize)
        let data = Data(buffer.readableBytesView)
        let object: [String: Any]
        do {
            guard let decoded = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw HTTPError(.badRequest, message: "Request body must be a JSON object")
            }
            object = decoded
        } catch let error as HTTPError {
            throw error
        } catch {
            throw HTTPError(.badRequest, message: "Invalid JSON request body")
        }

        if let allowed = Self.allowedKeys(for: type),
           !Set(object.keys).isSubset(of: allowed) {
            // Do not echo unknown names: an attacker can place a secret in a JSON key.
            throw HTTPError(.badRequest, message: "Request contains unsupported fields")
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(T.self, from: data)
    }

    private static func allowedKeys<T>(for type: T.Type) -> Set<String>? {
        let identifier = ObjectIdentifier(type)
        if identifier == ObjectIdentifier(EncryptionRequest.self) {
            return ["plaintext_base64", "key_base64"]
        }
        if identifier == ObjectIdentifier(DecryptionRequest.self) {
            return ["ciphertext_base64", "key_base64", "nonce_base64", "tag_base64"]
        }
        if identifier == ObjectIdentifier(VerificationRequest.self) {
            return ["data_base64", "signature_base64", "public_key_base64"]
        }
        if identifier == ObjectIdentifier(HashRequest.self) {
            return ["data_base64", "algorithm"]
        }
        if identifier == ObjectIdentifier(KeyExchangeRequest.self) {
            return ["private_key_base64", "other_public_key_base64"]
        }
        if identifier == ObjectIdentifier(KeyHandleCreateRequest.self) {
            return ["identity_id", "purpose", "label"]
        }
        if identifier == ObjectIdentifier(KeyHandleReferenceRequest.self) {
            return ["handle"]
        }
        if identifier == ObjectIdentifier(KeyHandleSignGatewayRequest.self) {
            return [
                "schema", "key_handle", "canonical_bytes_base64", "payload_sha256",
                "handle", "purpose", "actor_id", "request_id",
                "canonical_payload_base64", "expires_at",
            ]
        }
        if identifier == ObjectIdentifier(KeyHandleVerifyGatewayRequest.self) {
            return [
                "schema", "key_handle", "canonical_bytes_base64", "payload_sha256",
                "handle", "purpose", "actor_id", "request_id", "issued_at",
                "canonical_payload_base64", "signature_base64", "expires_at",
            ]
        }
        if identifier == ObjectIdentifier(DataKeyHandleCreateRequest.self) {
            return [
                "request_id", "run_id", "principal_id", "purpose",
                "classification", "retention_days", "label",
            ]
        }
        if identifier == ObjectIdentifier(DataKeyHandleReferenceRequest.self) {
            return ["handle"]
        }
        if identifier == ObjectIdentifier(DataKeyHandleEncryptRequest.self) {
            return [
                "handle", "request_id", "principal_id", "plaintext_base64",
                "plaintext_sha256", "aad_base64",
            ]
        }
        if identifier == ObjectIdentifier(DataKeyHandleDecryptRequest.self) {
            return [
                "handle", "request_id", "principal_id", "ciphertext_base64",
                "nonce_base64", "tag_base64", "plaintext_sha256", "aad_base64",
            ]
        }
        if identifier == ObjectIdentifier(DataKeyHandleDestroyRequest.self) {
            return ["handle", "principal_id", "request_id", "reason"]
        }
        return nil
    }
}
