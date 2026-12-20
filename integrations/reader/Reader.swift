import Foundation

// Only the typed display crosses from the evidence reader into the conversation.
struct Control: Decodable {
    let control, outcome: String
    let outstanding, exclusion, unanswered: String?
    let disputed: Bool
}
struct Panel: Decodable {
    let assigned, returned, superseded: Int
    let closing: String
}
struct Facts: Decodable {
    let revision_label, snapshot_label, verified_controls: Int
    let saved_cases, open_cases: Int?
    let observed_at: String?
    let results_pending: Bool?
    let history, session, decision, next: String
    let controls: [Control]
    let panel: Panel?
}
struct Display: Decodable {
    struct SavedReading: Decodable {
        let role, state: String
        let disagreements: [String]
    }
    let source, freshness: String
    let record: Facts?
    let readings: [SavedReading]
}
struct Preview: Decodable {
    let snapshot_id: String?
    let approval_id, screen_sha256, screen: String
    let view: Display
}

func privateBuffer() throws -> FileHandle {
    let path = "/private/tmp/scorchkit-stream." + UUID().uuidString
    let fd = open(path, O_CREAT | O_RDWR | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    try require(fd >= 0, "A local stream was unavailable.")
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try require(unlink(path) == 0, "Could not protect the local stream.")
    return file
}

extension Project {
    func validate(_ source: Source) throws {
        try require(isDigest(source.checksum), "Invalid record identity.")
        if source.fixture { return }
        let pins = source.pins
        try require(pins.count <= 136 && pins.count.isMultiple(of: 2), "Invalid pin count.")
        var seen = Set<String>()
        for i in stride(from: 0, to: pins.count, by: 2) {
            let flag = pins[i], value = pins[i+1]
            try require(seen.insert(flag).inserted || flag == "--revoked-producer", "Duplicate pin.")
            switch flag {
            case "--expect-plan", "--current", "--revoked-producer":
                try require(isDigest(value), "Invalid review pin.")
            case "--implementation":
                try require(releaseFiles["scorchkit"] == value, "The approved reader differs from this release.")
            case "--issuer-key":
                try require(value.count <= 64 && Data(base64Encoded: value)?.count == 32, "Invalid issuer.")
            default: throw ReviewProblem.message("Unsupported reader option.")
            }
        }
        try require(seen.contains("--expect-plan") && seen.contains("--implementation"),
                    "Supply the accepted plan and reader pins or explicitly identify a synthetic fixture.")
    }

    // Only the reviewed status operation is available. Never read an operator-supplied program.
    func invoke(_ source: Source, _ data: Data, _ mode: [String]) throws -> Data {
        try validate(source)
        try require(data.count <= inputLimit && digest(data) == source.checksum,
                    "Record changed. Import a new version before reading it.")
        let input = try privateBuffer(), output = try privateBuffer()
        defer { try? input.close(); try? output.close() }
        try input.write(contentsOf: data)
        try input.seek(toOffset: 0)
        let child = Process()
        let program = package.release.appendingPathComponent("scorchkit")
        try require(try fileDigest(program) == releaseFiles["scorchkit"],
                    "Reader changed. Restore this release.")
        child.executableURL = program
        child.arguments = ["review-status"] + source.pins + mode
        child.currentDirectoryURL = root
        child.environment = ["PATH": "/usr/bin:/bin", "HOME": root.path]
        child.standardInput = input
        child.standardOutput = output
        child.standardError = FileHandle.nullDevice
        let done = DispatchSemaphore(value: 0)
        child.terminationHandler = { _ in done.signal() }
        try audit("read", source.checksum)
        try child.run()
        if done.wait(timeout: .now() + 8) == .timedOut {
            if child.isRunning { kill(child.processIdentifier, SIGKILL) }
            child.waitUntilExit()
            throw ReviewProblem.message("Reader timed out.")
        }
        try require(child.terminationStatus == 0, "Reader rejected the record, approval or pins.")
        try output.seek(toOffset: 0)
        let bytes = try output.read(upToCount: 32769) ?? Data()
        try require(!bytes.isEmpty && bytes.count <= 32768, "Reader returned invalid output.")
        return bytes
    }

    func readProjection(_ source: Source, _ data: Data) throws -> Preview {
        let bytes = try invoke(source, data, ["--preview"])
        let result = try JSONDecoder().decode(Preview.self, from: bytes)
        try require(result.screen_sha256 == digest(Data(result.screen.utf8)) &&
                    result.screen.utf8.allSatisfy({ $0 == 10 || (32...126).contains($0) }),
                    "Display verification failed.")
        return result
    }

    func original(_ label: String) throws -> (Source, Data) {
        guard let source = index.saved[label] else { throw ReviewProblem.message("No such review.") }
        try validate(source)
        let dir = root.appendingPathComponent("records")
        try secureFolder(dir)
        return (source, try privateFile(dir.appendingPathComponent(source.checksum + ".json")))
    }

    func load(_ label: String) throws -> Preview {
        let (source, data) = try original(label)
        return try readProjection(source, data)
    }
}
