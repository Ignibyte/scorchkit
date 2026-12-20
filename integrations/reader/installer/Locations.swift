import Foundation

// Existing parent folders may be readable, but another account must not be able to replace entries.
private func parent(_ url: URL, make: Bool = true) throws {
    if make && mkdir(url.path, 0o700) != 0 && errno != EEXIST {
        throw ReviewProblem.message("Could not create the user installation folder.")
    }
    var st = stat()
    try require(lstat(url.path, &st) == 0 && st.st_uid == getuid() &&
                st.st_mode & S_IFMT == S_IFDIR && st.st_mode & 0o022 == 0 &&
                (try canonical(url.path)) == url.path, "Unsafe installation parent.")
}

func replaceLink(_ link: URL, target: String) throws {
    let temp = link.deletingLastPathComponent().appendingPathComponent(".scorchkit-" + UUID().uuidString)
    try fm.createSymbolicLink(atPath: temp.path, withDestinationPath: target)
    defer { if exists(temp) { try? fm.removeItem(at: temp) } }
    try require(rename(temp.path, link.path) == 0, "Could not activate a command.")
}

func linkValue(_ link: URL) throws -> String? {
    if !exists(link) { return nil }
    return try fm.destinationOfSymbolicLink(atPath: link.path)
}

struct Locations {
    let home, base, bin, versions, current, prior, profile: URL
    let lock: FileHandle
    let shellText = Data("# ScorchKit saved reviews\nexport PATH=\"$HOME/.local/bin:$PATH\"\n".utf8)

    init() throws {
        guard let raw = ProcessInfo.processInfo.environment["HOME"], raw.hasPrefix("/"),
              !raw.contains("\n"), !raw.contains(":") else { throw ReviewProblem.message("Invalid home directory.") }
        home = URL(fileURLWithPath: raw, isDirectory: true)
        try parent(home, make: false)
        let local = home.appendingPathComponent(".local")
        let share = local.appendingPathComponent("share")
        bin = local.appendingPathComponent("bin")
        for path in [local, share, bin] { try parent(path) }
        base = share.appendingPathComponent("scorchkit-reader")
        try secureFolder(base, create: true)
        lock = try installationLock(base, exclusive: true)
        versions = base.appendingPathComponent("versions")
        for path in [versions, base.appendingPathComponent("diagnostics"), base.appendingPathComponent("sample")] {
            try secureFolder(path, create: true)
        }
        current = base.appendingPathComponent("current")
        prior = base.appendingPathComponent("original-omp")
        profile = home.appendingPathComponent(".zshrc")
    }

    func currentName() throws -> String? {
        guard let value = try linkValue(current) else { return nil }
        let name = String(value.suffix(16))
        try require(isVersion(name) && value == "versions/" + name, "Unexpected application link.")
        return name
    }

    func checkCommands() throws {
        for name in ["omp","scorchkit"] {
            let actual = try linkValue(bin.appendingPathComponent(name))
            try require(actual == current.appendingPathComponent(name).path,
                        "The installed command changed. Preserve it and investigate before continuing.")
        }
    }

    func checkPath() throws -> Bool {
        let vars = ProcessInfo.processInfo.environment
        let shell = vars["SHELL"] ?? "/bin/zsh"
        try require(shell == "/bin/zsh" && (vars["ZDOTDIR"] ?? home.path) == home.path,
                    "Use a supported zsh home.")
        let paths = (vars["PATH"] ?? "").components(separatedBy: ":")
        for path in paths {
            try require(path.hasPrefix("/"), "Resolve relative or empty PATH entries before installation.")
            if path == bin.path { return false }
            for name in ["omp", "scorchkit"] where access(path + "/" + name, X_OK) == 0 {
                throw ReviewProblem.message("An earlier command on PATH would hide the installation.")
            }
        }
        try require(!exists(profile),
                    "Existing shell settings conflict. No startup file will be overwritten.")
        return true
    }

    func audit(_ action: String, version: String) throws {
        let dest = base.appendingPathComponent("diagnostics/\(UUID().uuidString).json")
        try store(["action": action, "version": version,
                   "time": ISO8601DateFormatter().string(from: Date())], dest)
    }

    func restoreCommand(_ pin: String?) throws {
        let omp = bin.appendingPathComponent("omp")
        guard let pin else { try fm.removeItem(at: omp); return }
        try require(try fileDigest(prior) == pin, "Original command changed.")
        let temp = bin.appendingPathComponent(".old-omp-" + UUID().uuidString)
        defer { if exists(temp) { try? fm.removeItem(at: temp) } }
        try fm.copyItem(at: prior, to: temp)
        try require(try fileDigest(temp) == pin, "Original command could not be restored.")
        try require(rename(temp.path, omp.path) == 0, "Could not restore the original OMP.")
    }
}
