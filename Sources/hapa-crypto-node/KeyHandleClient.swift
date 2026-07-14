import Foundation
import HapaCrypto
import Hummingbird

private final class BoundedNoRedirectLoader: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maximumBytes: Int
    private let lock = NSLock()
    private var continuation: CheckedContinuation<(Data, URLResponse), Error>?
    private var received = Data()
    private var response: URLResponse?
    private var session: URLSession?
    private var tooLarge = false

    init(maximumBytes: Int) {
        self.maximumBytes = maximumBytes
    }

    func load(
        _ request: URLRequest,
        configuration: URLSessionConfiguration
    ) async throws -> (Data, URLResponse) {
        try await withCheckedThrowingContinuation { continuation in
            self.lock.lock()
            self.continuation = continuation
            let session = URLSession(
                configuration: configuration,
                delegate: self,
                delegateQueue: nil
            )
            self.session = session
            let task = session.dataTask(with: request)
            self.lock.unlock()
            task.resume()
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        self.lock.lock()
        self.response = response
        if response.expectedContentLength > Int64(self.maximumBytes) {
            self.tooLarge = true
            self.lock.unlock()
            completionHandler(.cancel)
            return
        }
        self.lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive data: Data
    ) {
        self.lock.lock()
        if self.received.count > self.maximumBytes - data.count {
            self.tooLarge = true
            self.lock.unlock()
            dataTask.cancel()
            return
        }
        self.received.append(data)
        self.lock.unlock()
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didCompleteWithError error: Error?
    ) {
        self.lock.lock()
        let continuation = self.continuation
        let data = self.received
        let response = self.response
        let tooLarge = self.tooLarge
        let activeSession = self.session
        self.continuation = nil
        self.session = nil
        self.received = Data()
        self.lock.unlock()

        activeSession?.finishTasksAndInvalidate()
        guard let continuation else { return }
        if tooLarge {
            continuation.resume(throwing: KeyHandleClientError.responseTooLarge)
        } else if error != nil || response == nil {
            continuation.resume(throwing: KeyHandleClientError.unavailable)
        } else {
            continuation.resume(returning: (data, response!))
        }
    }
}

enum KeyHandleClientError: Error {
    case unavailable
    case invalidConfiguration
    case invalidRequest(String)
    case upstream(status: Int, message: String)
    case responseTooLarge

    func asHTTPError() -> HTTPError {
        switch self {
        case .unavailable:
            return HTTPError(.serviceUnavailable, message: "Hapa Keys key-handle custody is unavailable")
        case .invalidConfiguration:
            return HTTPError(.serviceUnavailable, message: "Hapa Keys key-handle custody is misconfigured")
        case .invalidRequest(let message):
            return HTTPError(.badRequest, message: message)
        case .responseTooLarge:
            return HTTPError(.badGateway, message: "Hapa Keys returned an oversized response")
        case .upstream(let status, _):
            switch status {
            case 400:
                return HTTPError(.badRequest, message: "Hapa Keys rejected an invalid request")
            case 401:
                return HTTPError(.serviceUnavailable, message: "Hapa Keys authentication failed")
            case 403:
                return HTTPError(.forbidden, message: "Hapa Keys denied the request")
            case 404:
                return HTTPError(.notFound, message: "Hapa Keys key handle was not found")
            case 409:
                return HTTPError(.conflict, message: "Hapa Keys rejected a conflicting request")
            case 413:
                return HTTPError(.contentTooLarge, message: "Hapa Keys rejected an oversized request")
            case 503:
                return HTTPError(.serviceUnavailable, message: "Hapa Keys custody is unavailable")
            default:
                return HTTPError(.badGateway, message: "Hapa Keys request failed")
            }
        }
    }
}

let hrtCapabilitySchema = "hapa.crypto.opaque-handle-capabilities.v1"
let hrtSignRequestSchema = "hapa.crypto.sign-by-handle.v1"
let hrtSignatureSchema = "hapa.crypto.signature-envelope.v1"
let hrtVerifyRequestSchema = "hapa.crypto.verify-by-handle.v1"
let hrtVerificationResultSchema = "hapa.crypto.verification-result.v1"
let hrtPortableSignatureSchema = "hapa.crypto.portable-key-handle-signature.v1"
let hrtDigestEnvelopeSchema = "hapa.crypto.canonical-bytes-digest.v1"

struct KeyHandleSignGatewayRequest: Codable {
    let schema: String?
    let key_handle: String?
    let canonical_bytes_base64: String?
    let payload_sha256: String?

    let handle: String?
    let purpose: String?
    let actor_id: String?
    let request_id: String?
    let canonical_payload_base64: String?
    let expires_at: String?

    func nativeRequest() throws -> KeyHandleSignRequest {
        guard schema == nil, key_handle == nil, canonical_bytes_base64 == nil, payload_sha256 == nil,
              let handle, let purpose, let actor_id, let request_id, let canonical_payload_base64 else {
            throw KeyHandleClientError.invalidRequest("invalid native key-handle signing request")
        }
        return KeyHandleSignRequest(
            handle: handle,
            purpose: purpose,
            actor_id: actor_id,
            request_id: request_id,
            canonical_payload_base64: canonical_payload_base64,
            expires_at: expires_at
        )
    }
}

struct KeyHandleVerifyGatewayRequest: Codable {
    let schema: String?
    let key_handle: String?
    let canonical_bytes_base64: String?
    let payload_sha256: String?

    let handle: String?
    let purpose: String?
    let actor_id: String?
    let request_id: String?
    let issued_at: String?
    let canonical_payload_base64: String?
    let signature_base64: String?
    let expires_at: String?

    func nativeRequest() throws -> KeyHandleVerifyRequest {
        guard schema == nil, key_handle == nil, canonical_bytes_base64 == nil, payload_sha256 == nil,
              let handle, let purpose, let actor_id, let request_id, let issued_at,
              let canonical_payload_base64, let signature_base64 else {
            throw KeyHandleClientError.invalidRequest("invalid native key-handle verification request")
        }
        return KeyHandleVerifyRequest(
            handle: handle,
            purpose: purpose,
            actor_id: actor_id,
            request_id: request_id,
            issued_at: issued_at,
            canonical_payload_base64: canonical_payload_base64,
            signature_base64: signature_base64,
            expires_at: expires_at
        )
    }
}

struct HRTDigestEnvelope: Codable, Equatable {
    let content_length: Int
    let payload_sha256: String
    let schema: String
}

struct KeyHandlePublicMetadata: Codable {
    let algorithm: String
    let exportable: Bool
    let handle: String
    let identity_id: String
    let key_version: Int
    let purpose: String
    let status: String
}

struct NativeKeyHandleSignResponse: Codable {
    let actor_id: String
    let algorithm: String
    let canonical_schema: String
    let expires_at: String?
    let handle: String
    let identity_id: String
    let issued_at: String
    let key_version: Int
    let payload_sha256: String
    let purpose: String
    let request_id: String
    let schema: String
    let signature_base64: String
    let signed_envelope_base64: String
}

struct NativeKeyHandleVerifyResponse: Codable {
    let actor_id: String
    let expired: Bool
    let handle: String
    let identity_id: String
    let key_status: String
    let key_version: Int
    let payload_sha256: String
    let purpose: String
    let request_id: String
    let trusted: Bool
    let valid: Bool
}

struct HRTPortableSignature: Codable {
    let actor_id: String
    let content_length: Int
    let expires_at: String?
    let handle: String
    let identity_id: String
    let issued_at: String
    let key_version: Int
    let native_canonical_payload_base64: String
    let native_payload_sha256: String
    let payload_sha256: String
    let purpose: String
    let request_id: String
    let schema: String
    let signature_base64: String
    let signed_envelope_base64: String
}

struct HRTSignatureResponse: Codable {
    let schema: String
    let key_handle: String
    let algorithm: String
    let payload_sha256: String
    let signature_base64: String
}

struct HRTVerificationResponse: Codable {
    let schema: String
    let verified: Bool
}

private struct DataKeyPublicMetadata: Codable {
    let algorithm: String
    let classification: String
    let created_at: String
    let custody: String
    let destroyed_at: String?
    let destruction_reason: String?
    let expires_at: String
    let exportable: Bool
    let handle: String
    let label: String
    let material_destroyed: Bool
    let principal_id: String
    let purpose: String
    let retention_days: Int
    let run_id: String
    let status: String
}

private struct DataKeyEncryptionResponse: Codable {
    let aad_sha256: String
    let algorithm: String
    let ciphertext_base64: String
    let handle: String
    let issued_at: String
    let nonce_base64: String
    let plaintext_sha256: String
    let principal_id: String
    let request_id: String
    let run_id: String
    let schema: String
    let tag_base64: String
}

private struct DataKeyDecryptionResponse: Codable {
    let accessed_at: String
    let handle: String
    let plaintext_base64: String
    let plaintext_sha256: String
    let request_id: String
    let schema: String
}

struct OpaqueDataKeyCapabilitiesResponse: ResponseGenerator, Codable {
    let schema: String
    let opaque_data_key_handles: Bool
    let algorithm: String
    let aad_schema: String
    let max_plaintext_bytes: Int
    let terminal_destroy: Bool
    let endpoints: [String: String]

    func response(from request: Request, context: some RequestContext) throws -> Response {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return keyHandleJSONResponse(try encoder.encode(self))
    }
}

struct HapaKeysCapabilities: Codable {
    struct Features: Codable {
        struct KeyHandles: Codable {
            let algorithm: String
            let canonical_schema: String
            let custody: String
            let exportable: Bool
            let max_payload_bytes: Int
        }

        struct DataKeyHandles: Codable {
            let aad_schema: String
            let algorithm: String
            let custody: String
            let exportable: Bool
            let max_plaintext_bytes: Int
            let terminal_destroy: Bool
        }

        let key_handles: KeyHandles
        let data_key_handles: DataKeyHandles?
    }

    let service: String
    let features: Features
}

struct KeyHandleClient {
    private static let maximumResponseBytes = 12 * 1024 * 1024
    private static let maximumRequestBytes = 12 * 1024 * 1024

    let baseURL: URL
    let token: String
    let configuration: URLSessionConfiguration

    static func resolve(rootPath: String) throws -> KeyHandleClient? {
        let environment = ProcessInfo.processInfo.environment
        let rawURL = environment["HAPA_KEYS_NODE_URL"] ?? "http://127.0.0.1:8733"
        guard let baseURL = URL(string: rawURL), isAllowedLoopbackURL(baseURL) else {
            throw KeyHandleClientError.invalidConfiguration
        }

        var token = environment["HAPA_KEYS_NODE_TOKEN"]?.trimmingCharacters(in: .whitespacesAndNewlines)
        if token?.isEmpty != false {
            var candidates: [URL] = []
            if let configuredPath = environment["HAPA_KEYS_NODE_TOKEN_FILE"], !configuredPath.isEmpty {
                candidates.append(URL(fileURLWithPath: configuredPath))
            }
            if let keysRoot = environment["HAPA_KEYS_NODE_ROOT"], !keysRoot.isEmpty {
                candidates.append(URL(fileURLWithPath: keysRoot).appendingPathComponent(".node_token"))
            }
            let rootURL = URL(fileURLWithPath: rootPath, isDirectory: true)
            candidates.append(
                rootURL.deletingLastPathComponent()
                    .appendingPathComponent("hapa-keys-node", isDirectory: true)
                    .appendingPathComponent(".node_token")
            )
            for candidate in candidates {
                if let value = try? String(contentsOf: candidate, encoding: .utf8)
                    .trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                    token = value
                    break
                }
            }
        }
        guard let resolvedToken = token, isValidBearerToken(resolvedToken) else {
            return nil
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 2
        configuration.timeoutIntervalForResource = 5
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        return KeyHandleClient(
            baseURL: baseURL,
            token: resolvedToken,
            configuration: configuration
        )
    }

    func post<T: Encodable>(_ path: String, payload: T) async throws -> Data {
        var request = try makeRequest(path: path, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body = try JSONEncoder().encode(payload)
        guard body.count <= Self.maximumRequestBytes else {
            throw KeyHandleClientError.invalidRequest("request body exceeds 12 MiB")
        }
        request.httpBody = body
        return try await perform(request)
    }

    func get(_ path: String) async throws -> Data {
        try await perform(makeRequest(path: path, method: "GET"))
    }

    private func makeRequest(path: String, method: String) throws -> URLRequest {
        var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)
        let basePath = components?.path.trimmingCharacters(in: CharacterSet(charactersIn: "/")) ?? ""
        let requestPath = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        components?.path = "/" + [basePath, requestPath].filter { !$0.isEmpty }.joined(separator: "/")
        guard let url = components?.url, Self.isAllowedLoopbackURL(url) else {
            throw KeyHandleClientError.invalidConfiguration
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        return request
    }

    private func perform(_ request: URLRequest) async throws -> Data {
        let data: Data
        let response: URLResponse
        do {
            let loader = BoundedNoRedirectLoader(maximumBytes: Self.maximumResponseBytes)
            (data, response) = try await loader.load(request, configuration: configuration)
        } catch let error as KeyHandleClientError {
            throw error
        } catch {
            throw KeyHandleClientError.unavailable
        }
        guard let httpResponse = response as? HTTPURLResponse,
              let finalURL = httpResponse.url,
              let requestedURL = request.url,
              finalURL == requestedURL,
              Self.isAllowedLoopbackURL(finalURL) else {
            throw KeyHandleClientError.unavailable
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw KeyHandleClientError.upstream(
                status: httpResponse.statusCode,
                message: ""
            )
        }
        guard (httpResponse.value(forHTTPHeaderField: "Content-Type") ?? "")
            .lowercased().contains("application/json") else {
            throw KeyHandleClientError.unavailable
        }
        return data
    }

    private static func isValidBearerToken(_ token: String) -> Bool {
        let bytes = Array(token.utf8)
        return (16...512).contains(bytes.count)
            && bytes.allSatisfy { (0x21...0x7e).contains($0) }
    }

    private static func isAllowedLoopbackURL(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "http",
              url.user == nil,
              url.password == nil,
              url.query == nil,
              url.fragment == nil,
              let host = url.host?.lowercased() else {
            return false
        }
        if host == "::1" {
            return true
        }
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4,
              let first = Int(octets[0]),
              first == 127 else {
            return false
        }
        return octets.allSatisfy { part in
            guard !part.isEmpty,
                  part.allSatisfy({ $0.isNumber }),
                  let value = Int(part) else {
                return false
            }
            return (0...255).contains(value)
        }
    }
}

func keyHandleJSONResponse(_ data: Data) -> Response {
    Response(
        status: .ok,
        headers: [.contentType: "application/json"],
        body: .init(byteBuffer: .init(data: data))
    )
}

func encodedKeyHandleJSONResponse<T: Encodable>(_ value: T) throws -> Response {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return keyHandleJSONResponse(try encoder.encode(value))
}

func requireHapaKeysOpaqueCapability(_ client: KeyHandleClient?) async throws {
    guard let client else {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
    do {
        let data = try await client.get("/capabilities")
        let capabilities = try JSONDecoder().decode(HapaKeysCapabilities.self, from: data)
        let handles = capabilities.features.key_handles
        guard capabilities.service == "hapa-keys-node",
              handles.algorithm == "ed25519",
              handles.canonical_schema == hapaKeyHandleCanonicalSchema,
              handles.custody == "hapa-keys-node",
              handles.exportable == false,
              handles.max_payload_bytes == hapaKeyHandleMaximumPayloadBytes else {
            throw KeyHandleClientError.unavailable
        }
    } catch let error as KeyHandleClientError {
        throw error.asHTTPError()
    } catch {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
}

func requireHapaKeysDataKeyCapability(_ client: KeyHandleClient?) async throws {
    guard let client else {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
    do {
        let data = try await client.get("/capabilities")
        let capabilities = try JSONDecoder().decode(HapaKeysCapabilities.self, from: data)
        guard let handles = capabilities.features.data_key_handles,
              capabilities.service == "hapa-keys-node",
              handles.algorithm == "aes-256-gcm",
              handles.aad_schema == "hapa.evidence.aad.v1",
              handles.custody == "hapa-keys-node",
              handles.exportable == false,
              handles.max_plaintext_bytes == hapaDataKeyMaximumPlaintextBytes,
              handles.terminal_destroy == true else {
            throw KeyHandleClientError.unavailable
        }
    } catch let error as KeyHandleClientError {
        throw error.asHTTPError()
    } catch {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
}

func forwardKeyHandleRequest<T: Encodable>(
    _ path: String,
    payload: T,
    client: KeyHandleClient?
) async throws -> Response {
    do {
        try validateKeyHandleRequest(payload)
        guard let client else {
            throw KeyHandleClientError.unavailable
        }
        if isDataKeyHandleRequest(payload) {
            try await requireHapaKeysDataKeyCapability(client)
        }
        let data = try await client.post(path, payload: payload)
        if isDataKeyHandleRequest(payload) {
            return keyHandleJSONResponse(
                try validateAndCanonicalizeDataKeyResponse(path: path, data: data, request: payload)
            )
        }
        return keyHandleJSONResponse(data)
    } catch let error as KeyHandleClientError {
        throw error.asHTTPError()
    } catch let error as KeyHandleContractError {
        throw KeyHandleClientError.invalidRequest(error.localizedDescription).asHTTPError()
    }
}

private func isDataKeyHandleRequest<T>(_ request: T) -> Bool {
    request is DataKeyHandleCreateRequest
        || request is DataKeyHandleReferenceRequest
        || request is DataKeyHandleEncryptRequest
        || request is DataKeyHandleDecryptRequest
        || request is DataKeyHandleDestroyRequest
}

private func validateAndCanonicalizeDataKeyResponse<T>(
    path: String,
    data: Data,
    request: T
) throws -> Data {
    guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw KeyHandleClientError.unavailable
    }
    let decoder = JSONDecoder()

    if let create = request as? DataKeyHandleCreateRequest {
        try requireExactKeys(
            object,
            [
                "algorithm", "classification", "created_at", "custody", "destroyed_at",
                "destruction_reason", "expires_at", "exportable", "handle", "label",
                "material_destroyed", "principal_id", "purpose", "retention_days",
                "run_id", "status",
            ]
        )
        let metadata = try decoder.decode(DataKeyPublicMetadata.self, from: data)
        try validateDataKeyMetadata(metadata)
        guard path == "/v2/data-key-handles/create",
              metadata.run_id == create.run_id,
              metadata.principal_id == create.principal_id,
              metadata.purpose == create.purpose,
              metadata.classification == create.classification,
              metadata.retention_days == create.retention_days,
              metadata.label == create.label,
              metadata.status == "active",
              metadata.material_destroyed == false else {
            throw KeyHandleClientError.unavailable
        }
        return data
    }

    if let reference = request as? DataKeyHandleReferenceRequest {
        try requireExactKeys(
            object,
            [
                "algorithm", "classification", "created_at", "custody", "destroyed_at",
                "destruction_reason", "expires_at", "exportable", "handle", "label",
                "material_destroyed", "principal_id", "purpose", "retention_days",
                "run_id", "status",
            ]
        )
        let metadata = try decoder.decode(DataKeyPublicMetadata.self, from: data)
        try validateDataKeyMetadata(metadata)
        guard path == "/v2/data-key-handles/public", metadata.handle == reference.handle else {
            throw KeyHandleClientError.unavailable
        }
        return data
    }

    if let encrypt = request as? DataKeyHandleEncryptRequest {
        try requireExactKeys(
            object,
            [
                "aad_sha256", "algorithm", "ciphertext_base64", "handle", "issued_at",
                "nonce_base64", "plaintext_sha256", "principal_id", "request_id",
                "run_id", "schema", "tag_base64",
            ]
        )
        let response = try decoder.decode(DataKeyEncryptionResponse.self, from: data)
        let ciphertext = try canonicalBase64(response.ciphertext_base64, maximum: hapaDataKeyMaximumPlaintextBytes)
        let plaintext = try canonicalBase64(encrypt.plaintext_base64, maximum: hapaDataKeyMaximumPlaintextBytes)
        let nonce = try canonicalBase64(response.nonce_base64, maximum: 12)
        let tag = try canonicalBase64(response.tag_base64, maximum: 16)
        let aad = try KeyHandleContractValidator.decodeCanonicalPayload(encrypt.aad_base64)
        guard let aadObject = try? JSONSerialization.jsonObject(with: aad) as? [String: Any],
              let aadRunID = aadObject["run_id"] as? String else {
            throw KeyHandleClientError.unavailable
        }
        guard path == "/v2/data-key-handles/encrypt",
              response.schema == "hapa-data-key-encryption/v1",
              response.algorithm == "aes-256-gcm",
              response.handle == encrypt.handle,
              response.request_id == encrypt.request_id,
              response.principal_id == encrypt.principal_id,
              response.run_id == aadRunID,
              response.plaintext_sha256 == encrypt.plaintext_sha256,
              response.aad_sha256 == hex(CryptoCore.sha256(data: aad)),
              ciphertext.count == plaintext.count,
              nonce.count == 12,
              tag.count == 16,
              isISO8601(response.issued_at) else {
            throw KeyHandleClientError.unavailable
        }
        return data
    }

    if let decrypt = request as? DataKeyHandleDecryptRequest {
        try requireExactKeys(
            object,
            [
                "accessed_at", "handle", "plaintext_base64", "plaintext_sha256",
                "request_id", "schema",
            ]
        )
        let response = try decoder.decode(DataKeyDecryptionResponse.self, from: data)
        let plaintext = try canonicalBase64(response.plaintext_base64, maximum: hapaDataKeyMaximumPlaintextBytes)
        guard path == "/v2/data-key-handles/decrypt",
              response.schema == "hapa-data-key-decryption/v1",
              response.handle == decrypt.handle,
              response.request_id == decrypt.request_id,
              response.plaintext_sha256 == decrypt.plaintext_sha256,
              response.plaintext_sha256 == hex(CryptoCore.sha256(data: plaintext)),
              isISO8601(response.accessed_at) else {
            throw KeyHandleClientError.unavailable
        }
        return data
    }

    if let destroy = request as? DataKeyHandleDestroyRequest {
        try requireExactKeys(
            object,
            [
                "algorithm", "classification", "created_at", "custody", "destroyed_at",
                "destruction_reason", "expires_at", "exportable", "handle", "label",
                "material_destroyed", "principal_id", "purpose", "retention_days",
                "run_id", "status",
            ]
        )
        let metadata = try decoder.decode(DataKeyPublicMetadata.self, from: data)
        try validateDataKeyMetadata(metadata)
        guard path == "/v2/data-key-handles/destroy",
              metadata.handle == destroy.handle,
              metadata.principal_id == destroy.principal_id,
              metadata.destruction_reason == destroy.reason,
              metadata.status == "destroyed",
              metadata.material_destroyed,
              metadata.destroyed_at != nil else {
            throw KeyHandleClientError.unavailable
        }
        return data
    }

    throw KeyHandleClientError.unavailable
}

private func validateDataKeyMetadata(_ metadata: DataKeyPublicMetadata) throws {
    try KeyHandleContractValidator.validateDataKeyHandle(metadata.handle)
    guard metadata.algorithm == "aes-256-gcm",
          metadata.custody == "hapa-keys-node",
          metadata.exportable == false,
          ["internal", "confidential", "restricted"].contains(metadata.classification),
          (1...3650).contains(metadata.retention_days),
          metadata.label.count <= 128,
          ["create_pending", "active", "expired", "destroy_pending", "destroyed"]
            .contains(metadata.status),
          isISO8601(metadata.created_at),
          isISO8601(metadata.expires_at),
          metadata.destroyed_at.map(isISO8601) ?? true else {
        throw KeyHandleClientError.unavailable
    }
    if metadata.status == "destroyed" {
        guard metadata.material_destroyed, metadata.destroyed_at != nil else {
            throw KeyHandleClientError.unavailable
        }
    } else if metadata.material_destroyed {
        throw KeyHandleClientError.unavailable
    }
}

private func requireExactKeys(_ object: [String: Any], _ expected: Set<String>) throws {
    guard Set(object.keys) == expected else {
        throw KeyHandleClientError.unavailable
    }
}

private func canonicalBase64(_ encoded: String, maximum: Int) throws -> Data {
    guard let decoded = Data(base64Encoded: encoded),
          decoded.base64EncodedString() == encoded,
          decoded.count <= maximum else {
        throw KeyHandleClientError.unavailable
    }
    return decoded
}

private func isISO8601(_ value: String) -> Bool {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if formatter.date(from: value) != nil { return true }
    formatter.formatOptions = [.withInternetDateTime]
    return formatter.date(from: value) != nil
}

func validateKeyHandleRequest<T>(_ request: T) throws {
    do {
        if let value = request as? KeyHandleCreateRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? KeyHandleReferenceRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? KeyHandleSignRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? KeyHandleVerifyRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? DataKeyHandleCreateRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? DataKeyHandleReferenceRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? DataKeyHandleEncryptRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? DataKeyHandleDecryptRequest {
            try KeyHandleContractValidator.validate(value)
        } else if let value = request as? DataKeyHandleDestroyRequest {
            try KeyHandleContractValidator.validate(value)
        } else {
            throw KeyHandleClientError.invalidRequest("unsupported key-handle request")
        }
    } catch let error as KeyHandleContractError {
        throw KeyHandleClientError.invalidRequest(error.localizedDescription)
    }
}

func signKeyHandleGateway(
    _ gateway: KeyHandleSignGatewayRequest,
    client: KeyHandleClient?
) async throws -> Response {
    guard let client else {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
    if gateway.schema == nil {
        do {
            let native = try gateway.nativeRequest()
            return try await forwardKeyHandleRequest(
                "/v2/key-handles/sign", payload: native, client: client
            )
        } catch let error as KeyHandleClientError {
            throw error.asHTTPError()
        }
    }
    do {
        guard gateway.schema == hrtSignRequestSchema,
              gateway.handle == nil,
              gateway.purpose == nil,
              gateway.actor_id == nil,
              gateway.request_id == nil,
              gateway.canonical_payload_base64 == nil,
              gateway.expires_at == nil,
              let handle = gateway.key_handle,
              let encodedBytes = gateway.canonical_bytes_base64,
              let claimedDigest = gateway.payload_sha256 else {
            throw KeyHandleClientError.invalidRequest("invalid Hapa Red Team signing request")
        }
        try KeyHandleContractValidator.validate(KeyHandleReferenceRequest(handle: handle))
        let (canonicalBytes, digest) = try validateHRTCanonicalBytes(
            encodedBytes, claimedDigest: claimedDigest
        )
        let publicData = try await client.post(
            "/v2/key-handles/public",
            payload: KeyHandleReferenceRequest(handle: handle)
        )
        let metadata = try JSONDecoder().decode(KeyHandlePublicMetadata.self, from: publicData)
        guard metadata.handle == handle,
              metadata.algorithm == "ed25519",
              metadata.exportable == false,
              metadata.status == "active" else {
            throw KeyHandleClientError.upstream(status: 409, message: "key handle is not active")
        }
        let digestEnvelope = HRTDigestEnvelope(
            content_length: canonicalBytes.count,
            payload_sha256: digest,
            schema: hrtDigestEnvelopeSchema
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let nativePayload = try encoder.encode(digestEnvelope)
        let nativePayloadBase64 = nativePayload.base64EncodedString()
        let requestSeed = Data((handle + "\u{0}" + digest).utf8)
        let nativeRequestID = "hrt:" + hex(CryptoCore.sha256(data: requestSeed))
        let nativeRequest = KeyHandleSignRequest(
            handle: handle,
            purpose: metadata.purpose,
            actor_id: metadata.identity_id,
            request_id: nativeRequestID,
            canonical_payload_base64: nativePayloadBase64
        )
        try KeyHandleContractValidator.validate(nativeRequest)
        let signData = try await client.post("/v2/key-handles/sign", payload: nativeRequest)
        let signed = try JSONDecoder().decode(NativeKeyHandleSignResponse.self, from: signData)
        let nativeDigest = hex(CryptoCore.sha256(data: nativePayload))
        guard signed.handle == handle,
              signed.identity_id == metadata.identity_id,
              signed.purpose == metadata.purpose,
              signed.actor_id == metadata.identity_id,
              signed.request_id == nativeRequestID,
              signed.key_version == metadata.key_version,
              signed.algorithm == "ed25519",
              signed.schema == "hapa-key-signature/v1",
              signed.canonical_schema == hapaKeyHandleCanonicalSchema,
              signed.payload_sha256 == nativeDigest else {
            throw KeyHandleClientError.unavailable
        }
        let portable = HRTPortableSignature(
            actor_id: signed.actor_id,
            content_length: canonicalBytes.count,
            expires_at: signed.expires_at,
            handle: signed.handle,
            identity_id: signed.identity_id,
            issued_at: signed.issued_at,
            key_version: signed.key_version,
            native_canonical_payload_base64: nativePayloadBase64,
            native_payload_sha256: nativeDigest,
            payload_sha256: digest,
            purpose: signed.purpose,
            request_id: signed.request_id,
            schema: hrtPortableSignatureSchema,
            signature_base64: signed.signature_base64,
            signed_envelope_base64: signed.signed_envelope_base64
        )
        let portableData = try encoder.encode(portable)
        guard portableData.count <= 16 * 1024 else {
            throw KeyHandleClientError.responseTooLarge
        }
        return try encodedKeyHandleJSONResponse(
            HRTSignatureResponse(
                schema: hrtSignatureSchema,
                key_handle: handle,
                algorithm: "ed25519",
                payload_sha256: digest,
                signature_base64: portableData.base64EncodedString()
            )
        )
    } catch let error as KeyHandleClientError {
        throw error.asHTTPError()
    } catch let error as KeyHandleContractError {
        throw KeyHandleClientError.invalidRequest(error.localizedDescription).asHTTPError()
    } catch {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
}

func verifyKeyHandleGateway(
    _ gateway: KeyHandleVerifyGatewayRequest,
    client: KeyHandleClient?
) async throws -> Response {
    guard let client else {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
    if gateway.schema == nil {
        do {
            let native = try gateway.nativeRequest()
            return try await forwardKeyHandleRequest(
                "/v2/key-handles/verify", payload: native, client: client
            )
        } catch let error as KeyHandleClientError {
            throw error.asHTTPError()
        }
    }
    do {
        guard gateway.schema == hrtVerifyRequestSchema,
              gateway.handle == nil,
              gateway.purpose == nil,
              gateway.actor_id == nil,
              gateway.request_id == nil,
              gateway.issued_at == nil,
              gateway.canonical_payload_base64 == nil,
              gateway.expires_at == nil,
              let handle = gateway.key_handle,
              let encodedBytes = gateway.canonical_bytes_base64,
              let claimedDigest = gateway.payload_sha256,
              let encodedPortable = gateway.signature_base64 else {
            throw KeyHandleClientError.invalidRequest("invalid Hapa Red Team verification request")
        }
        try KeyHandleContractValidator.validate(KeyHandleReferenceRequest(handle: handle))
        let (canonicalBytes, digest) = try validateHRTCanonicalBytes(
            encodedBytes, claimedDigest: claimedDigest
        )
        guard let portableData = Data(base64Encoded: encodedPortable),
              portableData.base64EncodedString() == encodedPortable,
              portableData.count <= 16 * 1024 else {
            return try encodedKeyHandleJSONResponse(
                HRTVerificationResponse(schema: hrtVerificationResultSchema, verified: false)
            )
        }
        let decoder = JSONDecoder()
        guard let portable = try? decoder.decode(HRTPortableSignature.self, from: portableData) else {
            return try encodedKeyHandleJSONResponse(
                HRTVerificationResponse(schema: hrtVerificationResultSchema, verified: false)
            )
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        guard (try? encoder.encode(portable)) == portableData,
              portable.schema == hrtPortableSignatureSchema,
              portable.handle == handle,
              portable.payload_sha256 == digest,
              portable.content_length == canonicalBytes.count else {
            return try encodedKeyHandleJSONResponse(
                HRTVerificationResponse(schema: hrtVerificationResultSchema, verified: false)
            )
        }
        let digestEnvelope = HRTDigestEnvelope(
            content_length: canonicalBytes.count,
            payload_sha256: digest,
            schema: hrtDigestEnvelopeSchema
        )
        let nativePayload = try encoder.encode(digestEnvelope)
        let nativePayloadBase64 = nativePayload.base64EncodedString()
        let nativeDigest = hex(CryptoCore.sha256(data: nativePayload))
        guard portable.native_canonical_payload_base64 == nativePayloadBase64,
              portable.native_payload_sha256 == nativeDigest else {
            return try encodedKeyHandleJSONResponse(
                HRTVerificationResponse(schema: hrtVerificationResultSchema, verified: false)
            )
        }
        let native = KeyHandleVerifyRequest(
            handle: portable.handle,
            purpose: portable.purpose,
            actor_id: portable.actor_id,
            request_id: portable.request_id,
            issued_at: portable.issued_at,
            canonical_payload_base64: portable.native_canonical_payload_base64,
            signature_base64: portable.signature_base64,
            expires_at: portable.expires_at
        )
        try KeyHandleContractValidator.validate(native)
        let verifyData = try await client.post("/v2/key-handles/verify", payload: native)
        let verified = try decoder.decode(NativeKeyHandleVerifyResponse.self, from: verifyData)
        let accepted = verified.valid
            && verified.trusted
            && !verified.expired
            && verified.handle == portable.handle
            && verified.identity_id == portable.identity_id
            && verified.key_version == portable.key_version
            && verified.purpose == portable.purpose
            && verified.actor_id == portable.actor_id
            && verified.request_id == portable.request_id
            && verified.payload_sha256 == nativeDigest
        return try encodedKeyHandleJSONResponse(
            HRTVerificationResponse(schema: hrtVerificationResultSchema, verified: accepted)
        )
    } catch let error as KeyHandleClientError {
        throw error.asHTTPError()
    } catch let error as KeyHandleContractError {
        throw KeyHandleClientError.invalidRequest(error.localizedDescription).asHTTPError()
    } catch {
        throw KeyHandleClientError.unavailable.asHTTPError()
    }
}

private func validateHRTCanonicalBytes(
    _ encoded: String,
    claimedDigest: String
) throws -> (Data, String) {
    guard let data = Data(base64Encoded: encoded),
          data.base64EncodedString() == encoded,
          !data.isEmpty else {
        throw KeyHandleClientError.invalidRequest("canonical_bytes_base64 is invalid")
    }
    guard data.count <= hapaKeyHandleMaximumPayloadBytes else {
        throw KeyHandleClientError.invalidRequest("canonical signing bytes exceed 64 KiB")
    }
    let digest = hex(CryptoCore.sha256(data: data))
    guard claimedDigest.count == 64,
          claimedDigest == claimedDigest.lowercased(),
          claimedDigest.allSatisfy({ $0.isHexDigit }),
          claimedDigest == digest else {
        throw KeyHandleClientError.invalidRequest("payload_sha256 does not match canonical bytes")
    }
    return (data, digest)
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}
