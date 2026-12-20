import Foundation

final class Manager {
    let paths: Locations
    let bundle: Package
    var registry: Registry

    init(_ release: Package) throws {
        paths = try Locations()
        registry = try Registry.read(paths.base)
        bundle = release
        // Only the journaled directory of an interrupted, exclusive preparation is disposable.
        if let pending = registry.pending {
            let temp = paths.versions.appendingPathComponent(".prepare-" + pending.uuidString)
            try paths.audit("recover-preparation", version: release.version)
            if exists(temp) {
                try secureFolder(temp)
                try fm.removeItem(at: temp)
            }
            registry.pending = nil
            try registry.save(paths.base)
        }
        if let tag = registry.installing {
            try paths.audit("recover-activation", version: tag)
            try restoreLinks(tag)
            registry.installing = nil
            try registry.save(paths.base)
        }
    }

    func installed(_ tag: String) throws -> Package {
        guard isVersion(tag), let key = registry.keys[tag] else {
            throw ReviewProblem.message("Unregistered release. No change made.")
        }
        let package = try Package(folder: paths.versions.appendingPathComponent(tag), key: key)
        try require(package.version == tag, "Mismatched release identity.")
        return package
    }

    func prepare() throws -> Package {
        let tag = bundle.version
        let dest = paths.versions.appendingPathComponent(tag)
        try paths.audit("prepare", version: tag)
        if let saved = registry.keys[tag] {
            try require(saved == bundle.key, "A different signature already uses this version.")
            return try installed(tag)
        }
        try require(registry.keys.count < 24, "Release history full. Keep a backup before reinstalling.")
        if !exists(dest) {
            let id = UUID()
            let tmp = paths.versions.appendingPathComponent(".prepare-" + id.uuidString)
            try require(!exists(tmp), "Staging directory already exists.")
            registry.pending = id
            try registry.save(paths.base)
            defer { if exists(tmp) { try? fm.removeItem(at: tmp) } }
            try fm.copyItem(at: bundle.folder, to: tmp)
            _ = try Package(folder: tmp, key: bundle.key)
            try fm.moveItem(at: tmp, to: dest)
        }
        // Also handles a completed copy interrupted before registration.
        let staged = try Package(folder: dest, key: bundle.key)
        try require(staged.version == tag, "Staged version differs.")
        try staged.check("--check")
        registry.keys[tag] = bundle.key
        registry.pending = nil
        try registry.save(paths.base)
        try paths.audit("prepared", version: tag)
        return staged
    }

    func activate(_ package: Package, adopt: String?, needCredential: Bool, rollback: Bool = false) throws {
        let active = try paths.currentName()
        try paths.audit("activate", version: package.version)
        try package.check("--check")
        if needCredential { try package.check("--reader-check") }
        if let active {
            try paths.checkCommands()
            _ = try installed(active)
            if let hash = registry.fallback {
                try require(try fileDigest(paths.prior) == hash, "Previous OMP changed.")
            }
            if active == package.version { return }
            if !rollback {
                registry.previous = registry.previous.filter { $0.value != package.version }
                registry.previous[package.version] = active
                try registry.save(paths.base)
            }
            try replaceLink(paths.current, target: "versions/" + package.version)
        } else {
            try firstInstall(package, adopt: adopt)
        }
        try paths.audit("active", version: package.version)
    }

    private func firstInstall(_ package: Package, adopt: String?) throws {
        let omp = paths.bin.appendingPathComponent("omp")
        let cli = paths.bin.appendingPathComponent("scorchkit")
        try require(!exists(cli), "Existing scorchkit command kept. Resolve the conflict first.")
        let needsProfile = try paths.checkPath()
        if exists(omp) {
            guard let pin = adopt, isDigest(pin), try fileDigest(omp) == pin else {
                throw ReviewProblem.message("Existing OMP kept. Adoption requires its verified SHA-256.")
            }
            try verifyNative(omp)
            if !exists(paths.prior) { try fm.copyItem(at: omp, to: paths.prior) }
            try require(try fileDigest(paths.prior) == pin, "The backup of OMP differs.")
            registry.fallback = pin
        } else {
            try require(adopt == nil && !exists(paths.prior), "The expected original OMP is unavailable.")
            registry.fallback = nil
        }
        registry.shell = needsProfile
        registry.installing = package.version
        try registry.save(paths.base)
        do {
            try replaceLink(paths.current, target: "versions/" + package.version)
            if needsProfile {
                try paths.shellText.write(to: paths.profile, options: .withoutOverwriting)
            }
            try fm.createSymbolicLink(at: cli, withDestinationURL: paths.current.appendingPathComponent("scorchkit"))
            if let pin = registry.fallback {
                try require(try fileDigest(omp) == pin, "Original OMP changed during install.")
                try replaceLink(omp, target: paths.current.appendingPathComponent("omp").path)
            } else {
                try fm.createSymbolicLink(at: omp, withDestinationURL: paths.current.appendingPathComponent("omp"))
            }
        } catch {
            try restoreLinks(package.version)
            registry.installing = nil
            try registry.save(paths.base)
            throw error
        }
        registry.installing = nil
        try registry.save(paths.base)
    }

    func rollback() throws {
        guard let current = try paths.currentName(), let before = registry.previous[current] else {
            throw ReviewProblem.message("There is no earlier verified release.")
        }
        try paths.audit("rollback", version: before)
        try activate(installed(before), adopt: nil, needCredential: false, rollback: true)
        print("Restored reader \(before). Project data retained.")
    }

    // A second invocation may find any prefix of the changes already applied.
    private func restoreLinks(_ tag: String) throws {
        let omp = paths.bin.appendingPathComponent("omp")
        let cli = paths.bin.appendingPathComponent("scorchkit")
        let active = try paths.currentName()
        try require(active == nil || active == tag, "Active reader changed during recovery.")
        let cliLink = try linkValue(cli)
        try require(cliLink == nil || cliLink == paths.current.appendingPathComponent("scorchkit").path,
                    "Another command replaced the installed reader.")
        var restore = false
        if exists(omp) {
            if let link = try? linkValue(omp) {
                try require(link == paths.current.appendingPathComponent("omp").path, "OMP link changed.")
                restore = true
            } else {
                try require(try fileDigest(omp) == registry.fallback, "Existing command changed.")
            }
        } else { restore = registry.fallback != nil }
        if registry.shell && exists(paths.profile) {
            try require(try privateFile(paths.profile) == paths.shellText,
                        "Shell profile changed. No commands removed.")
        }
        if restore { try paths.restoreCommand(registry.fallback) }
        if cliLink != nil { try fm.removeItem(at: cli) }
        if active != nil { try fm.removeItem(at: paths.current) }
        if registry.shell && exists(paths.profile) { try fm.removeItem(at: paths.profile) }
    }

    func uninstall() throws {
        guard let current = try registry.removing ?? paths.currentName() else {
            throw ReviewProblem.message("No active reader to uninstall.")
        }
        if registry.removing == nil {
            try paths.audit("uninstall", version: current)
            try paths.checkCommands()
            if registry.shell {
                try require(try privateFile(paths.profile) == paths.shellText,
                            "Shell profile changed. No commands removed.")
            }
            registry.removing = current
            try registry.save(paths.base)
        }
        try restoreLinks(current)
        if let pin = registry.fallback, exists(paths.prior), try fileDigest(paths.prior) == pin {
            try fm.removeItem(at: paths.prior)
        }
        var retained = 0
        for tag in registry.keys.keys {
            let folder = paths.versions.appendingPathComponent(tag)
            if !exists(folder) { continue }
            guard (try? installed(tag)) != nil else { retained += 1; continue }
            try fm.removeItem(at: folder)
        }
        try fm.removeItem(at: paths.base.appendingPathComponent("registry.json"))
        try paths.audit("uninstalled", version: current)
        if retained > 0 { print("Retained \(retained) changed version folders for inspection.") }
        print("Restored commands. Projects and Keychain entries retained.")
    }
}
