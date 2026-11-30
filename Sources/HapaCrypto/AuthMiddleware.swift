import Darwin
import Foundation
import Hummingbird
import Logging

@inline(never)
private func constantTimeTokenEqual(_ left: String, _ right: String) -> Bool {
    let leftBytes = Array(left.utf8)
    let rightBytes = Array(right.utf8)
    let count = max(leftBytes.count, rightBytes.count)
    var difference = UInt64(leftBytes.count ^ rightBytes.count)
    for index in 0..<count {
        let leftByte = index < leftBytes.count ? leftBytes[index] : 0
        let rightByte = index < rightBytes.count ? rightBytes[index] : 0
        difference |= UInt64(leftByte ^ rightByte)
    }
    return difference == 0
}

/// Middleware for Hapa Bearer Token authentication.
public struct HapaAuthMiddleware<Context: RequestContext>: RouterMiddleware {
    public let token: String

    public init(token: String) {
        self.token = token
    }

    public func handle(_ request: Request, context: Context, next: (Request, Context) async throws -> Response) async throws -> Response {
        guard let authHeader = request.headers[.authorization] else {
            throw HTTPError(.unauthorized, message: "Missing Authorization header")
        }

        let prefix = "Bearer "
        guard authHeader.hasPrefix(prefix) else {
            throw HTTPError(.unauthorized, message: "Invalid Authorization header format. Expected 'Bearer <token>'")
        }

        let providedToken = String(authHeader.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
        guard constantTimeTokenEqual(providedToken, token) else {
            throw HTTPError(.unauthorized, message: "Invalid token")
        }

        return try await next(request, context)
    }
}

/// Helper to resolve or generate the node token.
public struct TokenManager {
    public static func resolveToken(rootPath: String) -> String {
        let tokenFile = URL(fileURLWithPath: rootPath).appendingPathComponent(".node_token")
        
        if let envToken = ProcessInfo.processInfo.environment["HAPA_CRYPTO_NODE_TOKEN"], !envToken.isEmpty {
            return envToken
        }
        
        if let fileToken = try? String(contentsOf: tokenFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines), !fileToken.isEmpty {
            return fileToken
        }
        
        let newToken = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        if writeTokenExclusively(newToken, to: tokenFile) {
            print("Generated new node token and saved to .node_token")
            return newToken
        }
        // Another process may have won the exclusive create race.
        if let racedToken = try? String(contentsOf: tokenFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines), !racedToken.isEmpty {
            return racedToken
        }
        // Keep an ephemeral token if the filesystem is unavailable; never log its value.
        print("Generated an in-memory node token; .node_token could not be created securely")
        return newToken
    }

    private static func writeTokenExclusively(_ token: String, to url: URL) -> Bool {
        let flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW
        let descriptor = open(url.path, flags, S_IRUSR | S_IWUSR)
        guard descriptor >= 0 else { return false }
        let bytes = Array(token.utf8)
        var written = 0
        var succeeded = true
        while written < bytes.count {
            let count = bytes.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return -1 }
                return Darwin.write(descriptor, base.advanced(by: written), bytes.count - written)
            }
            if count <= 0 {
                succeeded = false
                break
            }
            written += count
        }
        if fsync(descriptor) != 0 {
            succeeded = false
        }
        if close(descriptor) != 0 {
            succeeded = false
        }
        if !succeeded {
            unlink(url.path)
        }
        return succeeded
    }
}
