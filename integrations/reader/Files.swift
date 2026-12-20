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

func installationLock(_ root: URL, exclusive: Bool) throws -> FileHandle {
    let fd = open(root.appendingPathComponent("install.lock").path,
                  O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
    var st = stat()
    guard fd >= 0, fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG,
          st.st_uid == getuid(), st.st_mode & 0o077 == 0, st.st_nlink == 1,
          flock(fd, (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB) == 0 else {
        if fd >= 0 { close(fd) }
        throw ReviewProblem.message("Installation busy or unsafe. Close open reviews before updating.")
    }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
}

struct Registry: Codable {
    var keys = [String:String]()
    var previous = [String:String]()
    var fallback: String?
    var pending: UUID?
    var installing: String?
    var removing: String?
    var shell = false

    static func read(_ base: URL) throws -> Registry {
        let file = base.appendingPathComponent("registry.json")
        if !exists(file) { return Registry() }
        let value = try JSONDecoder().decode(Registry.self, from: privateFile(file))
        try require(value.keys.count <= 24 && value.keys.keys.allSatisfy(isVersion) &&
                    value.previous.values.allSatisfy(isVersion) &&
                    value.installing.map(isVersion) != false && value.removing.map(isVersion) != false &&
                    value.fallback.map(isDigest) != false, "Invalid installation registry.")
        return value
    }

    func save(_ base: URL) throws {
        try store(self, base.appendingPathComponent("registry.json"))
    }
}

func isVersion(_ label: String) -> Bool {
    label.utf8.count == 16 && label.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}
