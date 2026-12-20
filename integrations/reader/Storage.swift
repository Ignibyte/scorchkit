import CryptoKit
import Foundation

// No names from the checkout, imported record or model are interpreted as paths.
enum ReviewProblem: Error {
    case message(String)
}

func require(_ ok: Bool, _ reason: String) throws {
    if !ok { throw ReviewProblem.message(reason) }
}

func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

let fm = FileManager.default
let inputLimit = 1_048_576

// Foundation shortens /private/tmp to /tmp. The sandbox evaluates the kernel path instead.
func canonical(_ path: String) throws -> String {
    guard let actual = realpath(path, nil) else {
        throw ReviewProblem.message("Could not resolve a local path.")
    }
    defer { free(actual) }
    return String(cString: actual)
}

func isLabel(_ s: String) -> Bool {
    !s.isEmpty && s.utf8.count <= 32 && s.utf8.allSatisfy {
        (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) ||
            $0 == 45 || $0 == 95
    }
}

func isDigest(_ s: String) -> Bool {
    s.utf8.count == 64 && s.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

func secureFolder(_ directory: URL, create: Bool = false) throws {
    let path = directory.path
    if create && mkdir(path, 0o700) != 0 && errno != EEXIST {
        throw ReviewProblem.message("Could not create private review storage.")
    }
    var info = stat()
    let resolved = try canonical(path)
    try require(lstat(path, &info) == 0 && info.st_uid == getuid() &&
                info.st_mode & S_IFMT == S_IFDIR && info.st_mode & 0o077 == 0 &&
                resolved == path, "A private directory is missing or unsafe.")
}

func exists(_ url: URL) -> Bool {
    var info = stat()
    return lstat(url.path, &info) == 0 || errno != ENOENT
}

private func openFile(_ url: URL, _ limit: Int) throws -> (FileHandle, Int) {
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    try require(fd >= 0, "A required file is unavailable.")
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var info = stat()
    try require(fstat(fd, &info) == 0 && info.st_uid == getuid() && info.st_nlink == 1 &&
                info.st_mode & S_IFMT == S_IFREG && info.st_mode & 0o077 == 0 &&
                info.st_size >= 0 && info.st_size <= limit, "Invalid review file or permissions.")
    return (file, Int(info.st_size))
}

func privateFile(_ url: URL, limit: Int = inputLimit) throws -> Data {
    let (file, size) = try openFile(url, limit)
    defer { try? file.close() }
    let data = try file.read(upToCount: size + 1) ?? Data()
    try require(data.count == size, "The file changed. Retry with a stable copy.")
    return data
}

func fileDigest(_ url: URL) throws -> String {
    let (file, size) = try openFile(url, 512 * 1024 * 1024)
    defer { try? file.close() }
    var left = size
    var hash = SHA256()
    while left > 0 {
        let data = try file.read(upToCount: min(1_048_576, left)) ?? Data()
        try require(!data.isEmpty, "Unexpected end of package file.")
        hash.update(data: data)
        left -= data.count
    }
    let end = try file.read(upToCount: 1)
    try require(end?.isEmpty != false, "Package changed during verification.")
    return hash.finalize().map { String(format: "%02x", $0) }.joined()
}

func store<T: Encodable>(_ value: T, _ url: URL) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(value)
    try require(data.count <= inputLimit, "Review state exceeds the allowed size.")
    try data.write(to: url, options: .atomic)
}

// macOS keeps the private store next to the versions directory, outside the source checkout.
struct Installation {
    let release: URL
    let base: URL

    init() throws {
        guard let executable = Bundle.main.executableURL else {
            throw ReviewProblem.message("Cannot locate the installed reader.")
        }
        release = URL(fileURLWithPath: try canonical(executable.path)).deletingLastPathComponent()
        let versions = release.deletingLastPathComponent()
        base = versions.deletingLastPathComponent()
        try require(versions.lastPathComponent == "versions" && release.lastPathComponent == releaseName,
                    "Unexpected installation layout.")
        for dir in [base, versions, release, release.appendingPathComponent("skills")] {
            try secureFolder(dir)
        }
        for (name, hash) in releaseFiles {
            let url = release.appendingPathComponent(name)
            try require(try fileDigest(url) == hash, "Package mismatch in \(name). Restore a verified release.")
        }
    }

    func location() throws -> String {
        let path = fm.currentDirectoryPath
        var info = stat()
        try require(lstat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR,
                    "Open the project in a trusted directory.")
        return digest(Data("\(info.st_dev)/\(info.st_ino)/\(path)".utf8))
    }

    func projectURL() throws -> URL {
        let root = base.appendingPathComponent("projects")
        try secureFolder(root, create: true)
        return root.appendingPathComponent(try location())
    }
}

struct Source: Codable {
    let checksum: String
    let pins: [String]
    var fixture: Bool { pins == ["--fixture"] }
}

struct Index: Codable {
    let schema: Int
    let name: String
    let location: String
    var selected: String
    var saved: [String: Source]
}

final class Project {
    let root: URL
    let package: Installation
    let lock: FileHandle
    var index: Index

    init(_ app: Installation, enroll: String? = nil) throws {
        package = app
        let place = try app.projectURL()
        let file = place.appendingPathComponent("project.json")
        root = place
        if let name = enroll {
            try require(isLabel(name), "Use a short project label with letters, digits, dash or underscore.")
            try require(mkdir(place.path, 0o700) == 0, "Already enrolled or unavailable. Existing data kept.")
            do {
                try secureFolder(place)
                for sub in ["records", "decisions", "reports", "state"] {
                    try secureFolder(place.appendingPathComponent(sub), create: true)
                }
                var saved: [String:Source] = [:]
                for label in ["A", "B", "NONE"] {
                    let bytes = try privateFile(app.release.appendingPathComponent(label + ".json"))
                    let key = digest(bytes)
                    try bytes.write(to: place.appendingPathComponent("records/\(key).json"),
                                    options: .withoutOverwriting)
                    saved[label] = Source(checksum: key, pins: ["--fixture"])
                }
                try store(Index(schema: 1, name: name, location: place.lastPathComponent,
                                selected: "B", saved: saved), file)
            } catch {
                try? fm.removeItem(at: place)
                throw error
            }
        }
        try secureFolder(place)
        for sub in ["records", "decisions", "reports", "state"] {
            try secureFolder(place.appendingPathComponent(sub))
        }
        let fd = open(place.appendingPathComponent(".lock").path,
                      O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        var st = stat()
        guard fd >= 0 && fstat(fd, &st) == 0 && st.st_mode & S_IFMT == S_IFREG &&
                st.st_uid == getuid() && st.st_mode & 0o077 == 0 && st.st_nlink == 1 &&
                flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            if fd >= 0 { close(fd) }
            throw ReviewProblem.message("Project busy or unsafe. Close its other review first.")
        }
        lock = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        index = try JSONDecoder().decode(Index.self, from: privateFile(file))
        try require(index.schema == 1 && index.location == place.lastPathComponent &&
                    isLabel(index.name) && index.saved.count <= 128 &&
                    index.saved.keys.allSatisfy({ isLabel($0) && $0.uppercased() == $0 }) &&
                    index.saved[index.selected] != nil,
                    "Project state does not match this folder.")
    }

    func audit(_ name: String, _ tag: String? = nil) throws {
        // Only closed event names and version digests are supplied by the host.
        let dir = root.appendingPathComponent("decisions")
        try secureFolder(root)
        try secureFolder(dir)
        let file = dir.appendingPathComponent("\(UUID().uuidString).json")
        try store(["event": name, "version": tag ?? "unknown",
                   "time": ISO8601DateFormatter().string(from: Date())], file)
    }

    func update(_ next: Index) throws {
        try secureFolder(root)
        try store(next, root.appendingPathComponent("project.json"))
        index = next
    }

    func select(_ name: String) throws {
        guard let record = index.saved[name] else {
            throw ReviewProblem.message("Unknown review. Choose a label from the saved list.")
        }
        _ = try load(name)
        var next = index
        next.selected = name
        try audit("select", record.checksum)
        try update(next)
    }

    func add(_ name: String, data: Data, pins: [String]) throws {
        try require(isLabel(name) && !["EMPTY", "PANEL", "UNAVAILABLE"].contains(name) &&
                    index.saved[name] == nil && index.saved.count < 128,
                    "Choose a new short review label. Existing records are immutable.")
        let source = Source(checksum: digest(data), pins: pins)
        _ = try readProjection(source, data)
        let directory = root.appendingPathComponent("records")
        try secureFolder(directory)
        let file = directory.appendingPathComponent("\(source.checksum).json")
        if exists(file) {
            let existing = try privateFile(file)
            try require(existing == data, "Stored bytes differ.")
        } else {
            try data.write(to: file, options: .withoutOverwriting)
        }
        var next = index
        next.saved[name] = source
        next.selected = name
        try audit("import", source.checksum)
        try update(next)
    }
}
