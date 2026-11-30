import Foundation
import Hummingbird
import Logging
import ArgumentParser
import CryptoKit
import HapaCrypto

@main
struct HapaCryptoNode: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "hapa-crypto",
        abstract: "Hapa Crypto Node — Swift-native cryptography service",
        subcommands: [Serve.self, Encrypt.self, Decrypt.self, Verify.self, Hash.self, Exchange.self],
        defaultSubcommand: Serve.self
    )
}

extension HapaCryptoNode {
    struct Serve: AsyncParsableCommand {
        @Option(name: .shortAndLong, help: "Port to bind to")
        var port: Int = 8736

        @Option(name: .shortAndLong, help: "Working directory")
        var cwd: String = FileManager.default.currentDirectoryPath

        func run() async throws {
            let logger = Logger(label: "hapa-crypto-node")
            let token = TokenManager.resolveToken(rootPath: cwd)
            let keyHandleClient = try KeyHandleClient.resolve(rootPath: cwd)
            let router = Router(context: HapaRequestContext.self)
            
            router.get("/") { _, _ in
                let htmlPath = URL(fileURLWithPath: cwd).appendingPathComponent("web/index.html")
                let htmlData = try Data(contentsOf: htmlPath)
                return Response(
                    status: .ok,
                    headers: [.contentType: "text/html"],
                    body: .init(byteBuffer: .init(data: htmlData))
                )
            }
            
            router.get("/health") { _, _ in
                return HealthResponse(ok: true, service: "hapa-crypto-node")
            }
            
            let authGroup = router.group()
                .add(middleware: HapaAuthMiddleware(token: token))
            
            authGroup.get("/v1/capabilities") { _, _ in
                try await requireHapaKeysOpaqueCapability(keyHandleClient)
                return OpaqueHandleCapabilitiesResponse(
                    schema: hrtCapabilitySchema,
                    opaque_key_handles: true,
                    canonical_bytes_signing: true,
                    algorithms: ["ed25519"],
                    endpoints: [
                        "sign": "/v2/key-handles/sign",
                        "verify": "/v2/key-handles/verify"
                    ]
                )
            }

            authGroup.get("/v1/data-key-capabilities") { _, _ in
                try await requireHapaKeysDataKeyCapability(keyHandleClient)
                return OpaqueDataKeyCapabilitiesResponse(
                    schema: "hapa.crypto.opaque-data-key-capabilities.v1",
                    opaque_data_key_handles: true,
                    algorithm: "aes-256-gcm",
                    aad_schema: "hapa.evidence.aad.v1",
                    max_plaintext_bytes: hapaDataKeyMaximumPlaintextBytes,
                    terminal_destroy: true,
                    endpoints: [
                        "create": "/v2/data-key-handles/create",
                        "public": "/v2/data-key-handles/public",
                        "encrypt": "/v2/data-key-handles/encrypt",
                        "decrypt": "/v2/data-key-handles/decrypt",
                        "destroy": "/v2/data-key-handles/destroy"
                    ]
                )
            }

            authGroup.get("/v1/capabilities/legacy") { _, _ in
                return CapabilitiesResponse(
                    api_version: "v1",
                    service: "hapa-crypto-node",
                    capabilities: [
                        "symmetric": ["aes-gcm"],
                        "signatures": ["ed25519"],
                        "key_exchange": ["p256"],
                        "identity": ["generate"],
                        "hashing": ["sha256", "sha512"],
                        "key_handles": [
                            "v2-create-public-sign-verify-rotate-revoke",
                            "hapa-keys-node-custody",
                            "ed25519",
                            "hapa-canonical-json-v1",
                            "non-exportable"
                        ],
                        "data_key_handles": [
                            "v2-create-public-encrypt-decrypt-destroy",
                            "hapa-keys-node-custody",
                            "aes-256-gcm",
                            "hapa-evidence-aad-v1",
                            "non-exportable",
                            "terminal-destroy"
                        ]
                    ]
                )
            }
            
            authGroup.post("/v1/identity/generate") { _, _ -> Response in
                throw HTTPError(
                    .gone,
                    message: "Raw identity export is retired; use POST /v2/key-handles/create"
                )
            }

            authGroup.post("/v1/encrypt") { request, context in
                let payload = try await request.decode(as: EncryptionRequest.self, context: context)
                guard let data = Data(base64Encoded: payload.plaintext_base64),
                      let keyData = Data(base64Encoded: payload.key_base64) else {
                    throw HTTPError(.badRequest, message: "Invalid base64 data")
                }
                let key = SymmetricKey(data: keyData)
                let result = try CryptoCore.encryptSymmetric(data: data, key: key)
                return EncryptionResponse(
                    ciphertext_base64: result.ciphertext.base64EncodedString(),
                    nonce_base64: Data(result.nonce).base64EncodedString(),
                    tag_base64: result.tag.base64EncodedString()
                )
            }

            authGroup.post("/v1/decrypt") { request, context in
                let payload = try await request.decode(as: DecryptionRequest.self, context: context)
                guard let ciphertext = Data(base64Encoded: payload.ciphertext_base64),
                      let keyData = Data(base64Encoded: payload.key_base64),
                      let nonceData = Data(base64Encoded: payload.nonce_base64),
                      let tag = Data(base64Encoded: payload.tag_base64) else {
                    throw HTTPError(.badRequest, message: "Invalid base64 data")
                }
                let key = SymmetricKey(data: keyData)
                let nonce = try AES.GCM.Nonce(data: nonceData)
                let plaintext = try CryptoCore.decryptSymmetric(ciphertext: ciphertext, key: key, nonce: nonce, tag: tag)
                return DecryptionResponse(plaintext_base64: plaintext.base64EncodedString())
            }

            authGroup.post("/v1/sign") { _, _ -> Response in
                throw HTTPError(
                    .gone,
                    message: "Raw signing is retired; use POST /v2/key-handles/sign"
                )
            }

            authGroup.post("/v1/verify") { request, context in
                let payload = try await request.decode(as: VerificationRequest.self, context: context)
                guard let data = Data(base64Encoded: payload.data_base64),
                      let sigData = Data(base64Encoded: payload.signature_base64),
                      let pubKeyData = Data(base64Encoded: payload.public_key_base64) else {
                    throw HTTPError(.badRequest, message: "Invalid base64 data")
                }
                let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyData)
                let isValid = CryptoCore.verifyEd25519(data: data, signature: sigData, publicKey: pubKey)
                return VerificationResponse(valid: isValid)
            }

            authGroup.post("/v1/hash") { request, context in
                let payload = try await request.decode(as: HashRequest.self, context: context)
                guard let data = Data(base64Encoded: payload.data_base64) else {
                    throw HTTPError(.badRequest, message: "Invalid base64 data")
                }
                let hashData: Data
                switch payload.algorithm.lowercased() {
                case "sha256":
                    hashData = CryptoCore.sha256(data: data)
                case "sha512":
                    hashData = CryptoCore.sha512(data: data)
                default:
                    throw HTTPError(.badRequest, message: "Unsupported algorithm: \(payload.algorithm)")
                }
                return HashResponse(hash_base64: hashData.base64EncodedString())
            }

            authGroup.post("/v1/exchange") { request, context in
                let payload = try await request.decode(as: KeyExchangeRequest.self, context: context)
                guard let privKeyData = Data(base64Encoded: payload.private_key_base64),
                      let pubKeyData = Data(base64Encoded: payload.other_public_key_base64) else {
                    throw HTTPError(.badRequest, message: "Invalid base64 data")
                }
                let privKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: privKeyData)
                let pubKey = try P256.KeyAgreement.PublicKey(rawRepresentation: pubKeyData)
                let secret = try CryptoCore.sharedSecretP256(privateKey: privKey, publicKey: pubKey)
                let sharedSecretData = secret.withUnsafeBytes { Data($0) }
                return KeyExchangeResponse(shared_secret_base64: sharedSecretData.base64EncodedString())
            }

            authGroup.post("/v2/key-handles/create") { request, context in
                let payload = try await request.decode(as: KeyHandleCreateRequest.self, context: context)
                return try await forwardKeyHandleRequest(
                    "/v2/key-handles/create", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/key-handles/public") { request, context in
                let payload = try await request.decode(as: KeyHandleReferenceRequest.self, context: context)
                return try await forwardKeyHandleRequest(
                    "/v2/key-handles/public", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/key-handles/sign") { request, context in
                let payload = try await request.decode(as: KeyHandleSignGatewayRequest.self, context: context)
                return try await signKeyHandleGateway(payload, client: keyHandleClient)
            }

            authGroup.post("/v2/key-handles/verify") { request, context in
                let payload = try await request.decode(as: KeyHandleVerifyGatewayRequest.self, context: context)
                return try await verifyKeyHandleGateway(payload, client: keyHandleClient)
            }

            authGroup.post("/v2/key-handles/rotate") { request, context in
                let payload = try await request.decode(as: KeyHandleReferenceRequest.self, context: context)
                return try await forwardKeyHandleRequest(
                    "/v2/key-handles/rotate", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/key-handles/revoke") { request, context in
                let payload = try await request.decode(as: KeyHandleReferenceRequest.self, context: context)
                return try await forwardKeyHandleRequest(
                    "/v2/key-handles/revoke", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/data-key-handles/create") { request, context in
                let payload = try await request.decode(
                    as: DataKeyHandleCreateRequest.self, context: context
                )
                return try await forwardKeyHandleRequest(
                    "/v2/data-key-handles/create", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/data-key-handles/public") { request, context in
                let payload = try await request.decode(
                    as: DataKeyHandleReferenceRequest.self, context: context
                )
                return try await forwardKeyHandleRequest(
                    "/v2/data-key-handles/public", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/data-key-handles/encrypt") { request, context in
                let payload = try await request.decode(
                    as: DataKeyHandleEncryptRequest.self, context: context
                )
                return try await forwardKeyHandleRequest(
                    "/v2/data-key-handles/encrypt", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/data-key-handles/decrypt") { request, context in
                let payload = try await request.decode(
                    as: DataKeyHandleDecryptRequest.self, context: context
                )
                return try await forwardKeyHandleRequest(
                    "/v2/data-key-handles/decrypt", payload: payload, client: keyHandleClient
                )
            }

            authGroup.post("/v2/data-key-handles/destroy") { request, context in
                let payload = try await request.decode(
                    as: DataKeyHandleDestroyRequest.self, context: context
                )
                return try await forwardKeyHandleRequest(
                    "/v2/data-key-handles/destroy", payload: payload, client: keyHandleClient
                )
            }

            let app = Application(
                router: router,
                configuration: .init(address: .hostname("127.0.0.1", port: port)),
                logger: logger
            )
            print("Hapa Crypto Node starting on 127.0.0.1:\(port)")
            try await app.runService()
        }
    }

    struct Encrypt: AsyncParsableCommand {
        @Argument(help: "Plaintext to encrypt")
        var plaintext: String
        @Option(name: .shortAndLong, help: "Base64 key (32 bytes for AES-256)")
        var key: String

        func run() async throws {
            guard let data = plaintext.data(using: .utf8),
                  let keyData = Data(base64Encoded: key) else {
                print("Error: Invalid input or key")
                return
            }
            let result = try CryptoCore.encryptSymmetric(data: data, key: SymmetricKey(data: keyData))
            let response = EncryptionResponse(
                ciphertext_base64: result.ciphertext.base64EncodedString(),
                nonce_base64: Data(result.nonce).base64EncodedString(),
                tag_base64: result.tag.base64EncodedString()
            )
            let jsonData = try JSONEncoder().encode(response)
            print(String(data: jsonData, encoding: .utf8)!)
        }
    }

    struct Decrypt: AsyncParsableCommand {
        @Argument(help: "Base64 ciphertext")
        var ciphertext: String
        @Option(name: .shortAndLong, help: "Base64 key")
        var key: String
        @Option(name: .shortAndLong, help: "Base64 nonce")
        var nonce: String
        @Option(name: .shortAndLong, help: "Base64 tag")
        var tag: String

        func run() async throws {
            guard let cipherData = Data(base64Encoded: ciphertext),
                  let keyData = Data(base64Encoded: key),
                  let nonceData = Data(base64Encoded: nonce),
                  let tagData = Data(base64Encoded: tag) else {
                print("Error: Invalid base64 input")
                return
            }
            let n = try AES.GCM.Nonce(data: nonceData)
            let plaintext = try CryptoCore.decryptSymmetric(ciphertext: cipherData, key: SymmetricKey(data: keyData), nonce: n, tag: tagData)
            print(String(data: plaintext, encoding: .utf8) ?? "Invalid UTF8 result")
        }
    }

    struct Verify: AsyncParsableCommand {
        @Argument(help: "Data to verify")
        var data: String
        @Option(name: .shortAndLong, help: "Base64 signature")
        var signature: String
        @Option(name: .shortAndLong, help: "Base64 public key")
        var key: String

        func run() async throws {
            guard let inputData = data.data(using: .utf8),
                  let sigData = Data(base64Encoded: signature),
                  let pubKeyData = Data(base64Encoded: key) else {
                print("Error: Invalid base64 input")
                return
            }
            let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyData)
            let isValid = CryptoCore.verifyEd25519(data: inputData, signature: sigData, publicKey: pubKey)
            print(isValid ? "VALID" : "INVALID")
        }
    }

    struct Hash: AsyncParsableCommand {
        @Argument(help: "Data to hash")
        var data: String
        @Option(name: .shortAndLong, help: "Algorithm (sha256|sha512)")
        var algo: String = "sha256"

        func run() async throws {
            guard let inputData = data.data(using: .utf8) else {
                print("Error: Invalid input")
                return
            }
            let hash: Data
            if algo.lowercased() == "sha512" {
                hash = CryptoCore.sha512(data: inputData)
            } else {
                hash = CryptoCore.sha256(data: inputData)
            }
            print(hash.base64EncodedString())
        }
    }

    struct Exchange: AsyncParsableCommand {
        @Option(name: .shortAndLong, help: "Base64 private key (P256)")
        var privateKey: String
        @Option(name: .shortAndLong, help: "Base64 other public key (P256)")
        var otherPublicKey: String

        func run() async throws {
            guard let privKeyData = Data(base64Encoded: privateKey),
                  let pubKeyData = Data(base64Encoded: otherPublicKey) else {
                print("Error: Invalid base64 input")
                return
            }
            let privKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: privKeyData)
            let pubKey = try P256.KeyAgreement.PublicKey(rawRepresentation: pubKeyData)
            let secret = try CryptoCore.sharedSecretP256(privateKey: privKey, publicKey: pubKey)
            let sharedSecretData = secret.withUnsafeBytes { Data($0) }
            print(sharedSecretData.base64EncodedString())
        }
    }
}

/// Request context for Hapa Crypto Node
struct HapaRequestContext: RequestContext {
    typealias Decoder = StrictRequestDecoder

    var coreContext: CoreRequestContextStorage
    var maxUploadSize: Int { hapaCryptoMaximumRequestBodyBytes }
    var requestDecoder: StrictRequestDecoder { StrictRequestDecoder() }

    init(source: Source) {
        self.coreContext = .init(source: source)
    }
}

// Codable responses for Hummingbird
struct HealthResponse: ResponseGenerator, Codable {
    let ok: Bool
    let service: String
    func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}

struct CapabilitiesResponse: ResponseGenerator, Codable {
    let api_version: String
    let service: String
    let capabilities: [String: [String]]
    func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}

struct OpaqueHandleCapabilitiesResponse: ResponseGenerator, Codable {
    let schema: String
    let opaque_key_handles: Bool
    let canonical_bytes_signing: Bool
    let algorithms: [String]
    let endpoints: [String: String]

    func response(from request: Request, context: some RequestContext) throws -> Response {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(self)
        return Response(
            status: .ok,
            headers: [.contentType: "application/json"],
            body: .init(byteBuffer: .init(data: data))
        )
    }
}

extension EncryptionResponse: ResponseGenerator {
    public func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}

extension DecryptionResponse: ResponseGenerator {
    public func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}

extension VerificationResponse: ResponseGenerator {
    public func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}

extension HashResponse: ResponseGenerator {
    public func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}

extension KeyExchangeResponse: ResponseGenerator {
    public func response(from request: Request, context: some RequestContext) throws -> Response {
        let data = try JSONEncoder().encode(self)
        return Response(status: .ok, headers: [.contentType: "application/json"], body: .init(byteBuffer: .init(data: data)))
    }
}
