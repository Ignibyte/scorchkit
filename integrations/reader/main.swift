import Foundation

let usage = """
ScorchKit saved reviews in OMP
  omp                       Open this folder's review
  omp sample                Open the installed sample project
  omp enroll LABEL          Register this folder and add the two sample records
  omp status                Show the selected review locally
  omp limit N               Set the project's UTC daily reading limit (0 to 12)
  omp select LABEL          Select an existing review
  omp import LABEL PINS     Read a new review-status document from stdin
  omp --check               Verify this installation without contacting a provider
  omp --reader-check        Test this release's Keychain access offline
  omp --configure-reader    Store a credential from a private input stream
Use --fixture for a fictional import. Saved records require independent plan and reader pins.
"""

func readInput(limit: Int = inputLimit) throws -> Data {
    var data = Data()
    let end = ProcessInfo.processInfo.systemUptime + 15
    var pollInput = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN), revents: 0)
    while data.count <= limit {
        let left = end - ProcessInfo.processInfo.systemUptime
        try require(left > 0 && poll(&pollInput, 1, Int32(max(0, left * 1000))) > 0, "Import timed out.")
        let bytes = try FileHandle.standardInput.read(upToCount: min(65_536, limit + 1 - data.count))
        guard let chunk = bytes, !chunk.isEmpty else { return data }
        data.append(chunk)
    }
    throw ReviewProblem.message("Input exceeds the size limit.")
}

func run() throws {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--help"] || args == ["-h"] { print(usage); return }
    let app = try Installation()
    if args == ["--version"] || args == ["-v"] {
        print("ScorchKit review \(releaseName) / OMP 19.8.4")
        return
    }
    if args == ["--check"] {
        print("ScorchKit review \(releaseName). Verified reader, OMP, interface and 6 role files.")
        print("Reader SHA-256 \(releaseFiles["scorchkit"] ?? "unknown")")
        return
    }
    if args == ["--reader-check"] || args == ["--configure-reader"] {
        let events = app.base.appendingPathComponent("diagnostics")
        try secureFolder(events, create: true)
        let configuring = args[0] == "--configure-reader"
        try store(["access": configuring ? "configure" : "check", "version": releaseName],
                  events.appendingPathComponent(UUID().uuidString + ".json"))
        if configuring {
            try require(isatty(STDIN_FILENO) == 0, "Provide the credential on a protected stream.")
            try Credential.provision(readInput(limit: 4096))
        } else {
            _ = try Credential.load()
        }
        print("Blackfrost Keychain entry readable for this version. Provider access untested.")
        return
    }
    let lease = try installationLock(app.base, exclusive: false)
    defer { try? lease.close() }
    if args == ["sample"] {
        let sample = app.base.appendingPathComponent("sample")
        try secureFolder(sample)
        try require(chdir(sample.path) == 0, "Sample project unavailable.")
        if !exists(try app.projectURL()) {
            let sampleProject = try Project(app, enroll: "Example")
            try sampleProject.audit("enroll")
        }
    }
    if args.count == 2 && args[0] == "enroll" {
        let project = try Project(app, enroll: args[1])
        try project.audit("enroll")
        print("Enrolled \(project.index.name). Type omp here to open the saved review.")
        return
    }
    guard exists(try app.projectURL()) else {
        if args.isEmpty {
            if let pin = try Registry.read(app.base).fallback {
                let prior = app.base.appendingPathComponent("original-omp")
                try require(try fileDigest(prior) == pin, "Previous OMP changed. Check the original installation.")
                umask(inheritedMask)
                execv(prior.path, CommandLine.unsafeArgv)
                throw ReviewProblem.message("Could not open the previous OMP.")
            }
            print("No project selected. Try omp sample or register a trusted folder with omp enroll LABEL.")
            return
        }
        throw ReviewProblem.message("No ScorchKit project is enrolled here. Use omp enroll LABEL in a trusted project.")
    }
    let project = try Project(app)
    let desk = Conversation(project)
    if args.isEmpty || args == ["sample"] { try interactive(desk); return }
    if args.count == 2 && args[0] == "limit", let value = Int(args[1]) {
        print(try desk.live.setLimit(value))
        return
    }
    if args.count == 2 && args[0] == "select" {
        try project.select(args[1].uppercased())
    } else if args.count >= 3 && args[0] == "import" {
        try require(isatty(STDIN_FILENO) != 1, "Supply a review on standard input.")
        let data = try readInput()
        try project.add(args[1].uppercased(), data: data, pins: Array(args.dropFirst(2)))
    } else if args != ["status"] { throw ReviewProblem.message(usage) }
    print(try desk.reply("status").joined(separator: "\n"))
}

func failure(_ text: String) -> Never {
    FileHandle.standardError.write(Data(("omp: " + text + "\n").utf8))
    exit(1)
}

let inheritedMask = umask(0o077)
do { try run() }
catch ReviewProblem.message(let message) { failure(message) }
catch { failure("Could not open the review. Check the installation, file ownership and selected record.") }
