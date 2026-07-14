import XCTest
import CryptoKit
import HapaCrypto

final class CryptoNodeTests: XCTestCase {
    func testSymmetricEncryption() throws {
        let plaintext = "Hapa Truth Invariant".data(using: .utf8)!
        let key = SymmetricKey(size: .bits256)
        
        let result = try CryptoCore.encryptSymmetric(data: plaintext, key: key)
        let decrypted = try CryptoCore.decryptSymmetric(
            ciphertext: result.ciphertext,
            key: key,
            nonce: result.nonce,
            tag: result.tag
        )
        
        XCTAssertEqual(plaintext, decrypted)
    }
    
    func testEd25519Signing() throws {
        let message = "Provenance Seal".data(using: .utf8)!
        let keyPair = CryptoCore.generateEd25519KeyPair()
        
        let signature = try CryptoCore.signEd25519(data: message, privateKey: keyPair.privateKey)
        let isValid = CryptoCore.verifyEd25519(data: message, signature: signature, publicKey: keyPair.publicKey)
        
        XCTAssertTrue(isValid)
    }
    
    func testGeneratedIdentityCanSignWithoutExportingMaterial() throws {
        let message = Data("identity-self-test".utf8)
        let keyPair = CryptoCore.generateEd25519KeyPair()
        let signature = try CryptoCore.signEd25519(data: message, privateKey: keyPair.privateKey)
        XCTAssertTrue(CryptoCore.verifyEd25519(data: message, signature: signature, publicKey: keyPair.publicKey))
    }

    func testKeyHandleCanonicalRequestValidation() throws {
        let canonical = Data("{\"scope_id\":\"scope-001\",\"targets\":[\"local\"]}".utf8).base64EncodedString()
        let request = KeyHandleSignRequest(
            handle: "hapa-key:0123456789abcdef0123456789abcdef",
            purpose: "red-team.scope-signing",
            actor_id: "avatar:sentinel",
            request_id: "scope-run-001",
            canonical_payload_base64: canonical
        )
        XCTAssertNoThrow(try KeyHandleContractValidator.validate(request))
    }

    func testKeyHandleRejectsNonCanonicalAndOversizedPayloads() throws {
        let nonCanonical = Data("{\"b\": 2, \"a\": 1}".utf8).base64EncodedString()
        let request = KeyHandleSignRequest(
            handle: "hapa-key:0123456789abcdef0123456789abcdef",
            purpose: "red-team.scope-signing",
            actor_id: "avatar:sentinel",
            request_id: "scope-run-002",
            canonical_payload_base64: nonCanonical
        )
        XCTAssertThrowsError(try KeyHandleContractValidator.validate(request)) { error in
            XCTAssertEqual(error as? KeyHandleContractError, .nonCanonicalPayload)
        }

        let oversizedData = Data("{\"blob\":\"\(String(repeating: "x", count: hapaKeyHandleMaximumPayloadBytes))\"}".utf8)
        let oversized = KeyHandleSignRequest(
            handle: request.handle,
            purpose: request.purpose,
            actor_id: request.actor_id,
            request_id: "scope-run-003",
            canonical_payload_base64: oversizedData.base64EncodedString()
        )
        XCTAssertThrowsError(try KeyHandleContractValidator.validate(oversized)) { error in
            XCTAssertEqual(error as? KeyHandleContractError, .payloadTooLarge)
        }
    }

    func testKeyHandleRejectsUntrustedHandleAndMalformedSignature() throws {
        let canonical = Data("{\"scope_id\":\"scope-001\"}".utf8).base64EncodedString()
        let badHandle = KeyHandleSignRequest(
            handle: "not-a-handle",
            purpose: "red-team.scope-signing",
            actor_id: "avatar:sentinel",
            request_id: "scope-run-004",
            canonical_payload_base64: canonical
        )
        XCTAssertThrowsError(try KeyHandleContractValidator.validate(badHandle)) { error in
            XCTAssertEqual(error as? KeyHandleContractError, .invalidHandle)
        }

        let badSignature = KeyHandleVerifyRequest(
            handle: "hapa-key:0123456789abcdef0123456789abcdef",
            purpose: "red-team.scope-signing",
            actor_id: "avatar:sentinel",
            request_id: "scope-run-004",
            issued_at: "2026-07-12T12:00:00Z",
            canonical_payload_base64: canonical,
            signature_base64: Data("short".utf8).base64EncodedString()
        )
        XCTAssertThrowsError(try KeyHandleContractValidator.validate(badSignature)) { error in
            XCTAssertEqual(error as? KeyHandleContractError, .invalidSignature)
        }
    }

    func testKeyHandleRequestsContainNoRawKeyFields() throws {
        let request = KeyHandleCreateRequest(
            identity_id: "avatar:sentinel",
            purpose: "red-team.scope-signing",
            label: "Sentinel signer"
        )
        let encoded = try JSONEncoder().encode(request)
        let json = String(decoding: encoded, as: UTF8.self).lowercased()
        XCTAssertFalse(json.contains("private"))
        XCTAssertFalse(json.contains("secret"))
    }

    func testDataKeyHandleContractsBindRunPrincipalClassificationAndAAD() throws {
        let plaintext = Data("evidence".utf8)
        let digest = SHA256.hash(data: plaintext).map { String(format: "%02x", $0) }.joined()
        let aad = Data(
            "{\"artifact_id\":\"artifact-001\",\"classification\":\"restricted\",\"content_sha256\":\"\(digest)\",\"principal_id\":\"avatar-scribe\",\"run_id\":\"run-001\",\"schema\":\"hapa.evidence.aad.v1\",\"scope_grant_id\":\"grant-001\"}".utf8
        ).base64EncodedString()
        let create = DataKeyHandleCreateRequest(
            request_id: "create-data-key-001",
            run_id: "run-001",
            principal_id: "avatar-scribe",
            purpose: "red-team.evidence",
            classification: "restricted",
            retention_days: 30,
            label: "Evidence"
        )
        let encrypt = DataKeyHandleEncryptRequest(
            handle: "hapa-data-key:0123456789abcdef0123456789abcdef",
            request_id: "encrypt-data-key-001",
            principal_id: "avatar-scribe",
            plaintext_base64: plaintext.base64EncodedString(),
            plaintext_sha256: digest,
            aad_base64: aad
        )
        XCTAssertNoThrow(try KeyHandleContractValidator.validate(create))
        XCTAssertNoThrow(try KeyHandleContractValidator.validate(encrypt))
        let encoded = String(decoding: try JSONEncoder().encode(create), as: UTF8.self).lowercased()
        XCTAssertFalse(encoded.contains("key_base64"))
        XCTAssertFalse(encoded.contains("private"))
        XCTAssertFalse(encoded.contains("secret"))
    }

    func testDataKeyHandleContractsRejectRawOrMalformedMaterial() throws {
        let destroy = DataKeyHandleDestroyRequest(
            handle: "hapa-key:0123456789abcdef0123456789abcdef",
            principal_id: "avatar-scribe",
            request_id: "destroy-data-key-001",
            reason: "retention elapsed"
        )
        XCTAssertThrowsError(try KeyHandleContractValidator.validate(destroy)) { error in
            XCTAssertEqual(error as? KeyHandleContractError, .invalidHandle)
        }
        let create = DataKeyHandleCreateRequest(
            request_id: "create-data-key-002",
            run_id: "run-002",
            principal_id: "avatar-scribe",
            purpose: "red-team.evidence",
            classification: "public",
            retention_days: 0
        )
        XCTAssertThrowsError(try KeyHandleContractValidator.validate(create))
    }
}
