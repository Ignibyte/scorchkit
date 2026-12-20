import CryptoKit
import Foundation
import Security

struct Manifest: Decodable {
    let schema: Int
    let version, source, platform, host: String
    let files: [String:String]
}

private let expected = Set([
    "omp", "runtime", "scorchkit", "extension.ts", "A.json", "B.json", "NONE.json",
    "skills/MANAGER.md", "skills/TENANT.md", "skills/SESSION.md", "skills/AUDIT.md",
    "skills/BUILD.md", "skills/CLOSE.md", "Install", "HELP.md", "LICENSE", "OMP-LICENSE"
])

func verifyNative(_ url: URL) throws {
    var code: SecStaticCode?
    let result = SecStaticCodeCreateWithPath(url as CFURL, [], &code)
    guard result == errSecSuccess, let code, SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess else {
        throw ReviewProblem.message("Native signature check failed.")
    }
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    let header = try file.read(upToCount: 8)
    try require(header == Data([0xcf,0xfa,0xed,0xfe,0x0c,0,0,1]) && access(url.path, X_OK) == 0,
                "Expected an executable Apple silicon build.")
}

struct Package {
    let folder: URL
    let manifest: Manifest
    let key: String
    var version: String { manifest.version }

    init(folder: URL, key: String) throws {
        self.folder = folder
        self.key = key
        try secureFolder(folder)
        try secureFolder(folder.appendingPathComponent("skills"))
        let data = try privateFile(folder.appendingPathComponent("manifest.json"), limit: 16384)
        let sig = try privateFile(folder.appendingPathComponent("manifest.sig"), limit: 64)
        guard let raw = Data(base64Encoded: key), raw.count == 32,
              let signer = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              signer.isValidSignature(sig, for: data) else {
            throw ReviewProblem.message("The package signature does not match the trusted key.")
        }
        let m = try JSONDecoder().decode(Manifest.self, from: data)
        try require(m.schema == 1 && isVersion(m.version) && m.source.count == 40 &&
                    m.source.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) &&
                    m.platform == "macOS-15-arm64" && m.host == "19.8.4" && Set(m.files.keys) == expected &&
                    m.files["runtime"] == "cf46730001de879bbceafdfbd7f1d915bf09ba3be5df55bb8c8eee8b42687bc8" &&
                    m.files["OMP-LICENSE"] == "16c45f9d667442781f03fa198914cc39abcaa48ec5ed8f644643e554ca2fbf63",
                    "Wrong application, OMP build or component list.")
        let top = Set(try fm.contentsOfDirectory(atPath: folder.path))
        let skills = try fm.contentsOfDirectory(atPath: folder.appendingPathComponent("skills").path)
        let actual = top.subtracting(["manifest.json","manifest.sig","skills"]).union(skills.map { "skills/" + $0 })
        try require(actual == expected, "Unknown or missing package component.")
        for (path, checksum) in m.files {
            let file = folder.appendingPathComponent(path)
            try require(try fileDigest(file) == checksum, "A signed package component changed.")
            if ["omp", "scorchkit", "Install", "runtime"].contains(path) { try verifyNative(file) }
        }
        manifest = m
    }

    func check(_ argument: String) throws {
        let child = Process()
        child.executableURL = folder.appendingPathComponent("omp")
        child.currentDirectoryURL = folder
        child.environment = ["PATH":"/usr/bin:/bin"]
        child.arguments = [argument]
        child.standardInput = FileHandle.nullDevice
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        let done = DispatchSemaphore(value: 0)
        child.terminationHandler = { _ in done.signal() }
        try child.run()
        if done.wait(timeout: .now() + 15) == .timedOut {
            if child.isRunning { kill(child.processIdentifier, SIGKILL) }
            child.waitUntilExit()
            throw ReviewProblem.message("Application check timed out.")
        }
        try require(child.terminationStatus == 0, "Staged application check failed (\(argument)).")
    }
}
