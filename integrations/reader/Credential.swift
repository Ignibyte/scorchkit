import Foundation
import LocalAuthentication
import Security

// A reader release cannot silently adopt the operator's separate chat credential.
enum Credential {
    static var reference: [String:Any] {
        let context = LAContext()
        context.interactionNotAllowed = true
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "local.scorchkit.reader.blackfrost." + releaseName,
            kSecAttrAccount as String: "saved-review",
            kSecUseAuthenticationContext as String: context
        ]
    }

    static func validate(_ input: Data) throws -> String {
        guard input.count <= 4096, let raw = String(data: input, encoding: .ascii) else {
            throw ReviewProblem.message("Invalid reader credential.")
        }
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        try require((32...220).contains(value.utf8.count) && value.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) ||
                $0 == 45 || $0 == 95 || $0 == 46
        }, "Invalid reader credential.")
        return value
    }

    static func load() throws -> String {
        var query = reference
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let code = SecItemCopyMatching(query as CFDictionary, &item)
        guard code == errSecSuccess, let data = item as? Data else {
            throw ReviewProblem.message("Reader credential unavailable. Local reports remain available.")
        }
        return try validate(data)
    }

    static func provision(_ bytes: Data) throws {
        let value = try validate(bytes)
        var item = reference
        item[kSecAttrLabel as String] = "ScorchKit saved reviews / Blackfrost / " + releaseName
        item[kSecValueData as String] = Data(value.utf8)
        let code = SecItemAdd(item as CFDictionary, nil)
        try require(code == errSecSuccess || code == errSecDuplicateItem, "Keychain setup unavailable.")
        try require(try load() == value, "Existing reader credential differs. Nothing replaced.")
    }
}
