import Foundation

struct Input: Decodable {
    let id: String
    let text: String
}

func sessionFolder() throws -> URL {
    let temp = URL(fileURLWithPath: "/private/tmp/scorchkit-omp-review." + UUID().uuidString)
    try require(mkdir(temp.path, 0o700) == 0, "Temporary storage unavailable.")
    return temp
}

private struct Progress: Encodable {
    let id: String
    let step: Int
    let rows: [String]
}

private func dispatch(_ desk: Conversation, _ dir: URL, _ active: inout String) throws {
    let inbox = dir.appendingPathComponent("request")
    guard exists(inbox) else { return }
    let request = try JSONDecoder().decode(Input.self, from: privateFile(inbox, limit: 16384))
    try require(UUID(uuidString: request.id) != nil, "Invalid display request.")
    try fm.removeItem(at: inbox)
    var rows: [String]
    do {
        rows = try desk.reply(request.text)
    } catch ReviewProblem.message(let reason) {
        rows = [reason, "No new result. Use “help” to see available reviews."]
    } catch {
        rows = ["Review unavailable. Check your local installation and saved data."]
    }
    try store(rows, dir.appendingPathComponent(request.id))
    active = request.id
}

private func advance(_ desk: Conversation, _ dir: URL, _ active: String, _ step: inout Int,
                     maySend: () -> Bool) throws {
    guard desk.live.active else { return }
    let rows: [String]
    do {
        guard try desk.live.advance(maySend: maySend), desk.live.following else { return }
        let view = try desk.project.load(desk.label)
        rows = try desk.title(view) + desk.live.display(view)
    } catch {
        do { try desk.live.stop("Reading interrupted") }
        catch { desk.live.abort() }
        guard desk.live.following else { return }
        rows = ["Reading interrupted. No retry. Check the selected source and type “readings”."]
    }
    step += 1
    try store(Progress(id: active, step: step, rows: rows), dir.appendingPathComponent("progress"))
}

// The interactive child must stay in the foreground terminal job. A background group would
// be suspended by macOS as soon as it attempted to read the user's first question.
func launch(_ command: [String], env: [String:String], in work: URL) throws -> pid_t {
    let original = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    try require(original >= 0, "Cannot retain the current directory.")
    defer { _ = fchdir(original); close(original) }
    try require(chdir(work.path) == 0, "Cannot enter the isolated session.")
    var args = command.map { strdup($0) }
    var vars = env.map { strdup($0.key + "=" + $0.value) }
    defer {
        args.forEach { free($0) }
        vars.forEach { free($0) }
    }
    try require(!args.contains(nil) && !vars.contains(nil), "Cannot prepare the terminal.")
    args.append(nil)
    vars.append(nil)
    var pid: pid_t = 0
    try require(posix_spawn(&pid, command[0], nil, nil, &args, &vars) == 0, "Could not launch OMP.")
    return pid
}

func interactive(_ desk: Conversation) throws {
    try require(isatty(STDIN_FILENO) == 1 && isatty(STDOUT_FILENO) == 1,
                "Run omp in a terminal or use omp status.")
    let temp = try sessionFolder()
    defer { try? fm.removeItem(at: temp) }
    let config = temp.appendingPathComponent(".omp/agent")
    let inbox = temp.appendingPathComponent("display")
    let work = temp.appendingPathComponent("conversation")
    for dir in [config, inbox, work] {
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    let package = desk.project.package
    let runtime = package.release.appendingPathComponent("runtime")
    let extensionPath = work.appendingPathComponent("extension.ts")
    let ui = try privateFile(package.release.appendingPathComponent("extension.ts"))
    try require(digest(ui) == releaseFiles["extension.ts"], "Restore the verified OMP extension.")
    try ui.write(to: extensionPath, options: .withoutOverwriting)
    // The terminal never holds a provider credential. All text is handled locally.
    let models = """
    {"providers":{"local":{"api":"openai-completions","baseUrl":"http://127.0.0.1:1/v1",
    "apiKey":"SK_INACTIVE","models":[{"id":"saved-review","name":"ScorchKit","reasoning":false,
    "contextWindow":32768,"maxTokens":1024}]}}}
    """
    try Data(models.utf8).write(to: config.appendingPathComponent("models.yml"))
    let settings = """
    setupVersion: 3
    spelling:
      autocomplete: "off"
    startup:
      quiet: true
      checkUpdate: false
      setupWizard: false
      changelogMode: hidden
    marketplace:
      autoUpdate: false
    statusLine:
      preset: custom
      leftSegments: [model]
      rightSegments: []
    """
    try Data(settings.utf8).write(to: config.appendingPathComponent("config.yml"))
    let env = ["HOME":temp.path, "TMPDIR":temp.path, "PATH":"/usr/bin:/bin",
               "SK_INACTIVE":UUID().uuidString, "SK_INBOX":inbox.path, "LANG":"en_US.UTF-8",
               "TERM":"xterm-256color", "OMP_DAEMON_IDLE_GRACE_MS":"250"]
    let profile = """
    (version 1)(allow default)
    (deny network-outbound)(allow network-outbound (remote unix-socket))
    (deny process-exec)(allow process-exec (literal (param "RUNTIME")))
    (deny file-read-data)
    (allow file-read-data (subpath (param "SESSION")) (literal (param "RUNTIME"))
        (literal "/") (subpath "/System") (subpath "/usr") (subpath "/dev")
        (subpath "/private/var/db/timezone") (subpath "/Library/Apple"))
    (deny file-write* (require-not (subpath (param "SESSION"))))
    (allow file-write* (literal "/dev/null") (literal "/dev/tty") (regex #"^/dev/ttys[0-9]+$"))
    """
    let command = [
        "/usr/bin/sandbox-exec", "-D", "SESSION=" + temp.path, "-D", "RUNTIME=" + runtime.path,
        "-p", profile, runtime.path, "--cwd", work.path, "--offline", "--no-prewalk",
        "--no-session", "--no-skills", "--no-rules", "--no-lsp", "--no-context-files",
        "--no-extensions", "--no-title", "--model", "local/saved-review",
        "--tools=", "--trusted-extension", extensionPath.path
    ]
    try desk.project.audit("open")
    let pid = try launch(command, env: env, in: work)
    defer { try? desk.live.stop("Session closed") }
    let stop = DispatchSemaphore(value: 0)
    let listeners = [SIGHUP, SIGTERM, SIGINT].map { number in
        signal(number, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
        source.setEventHandler { stop.signal() }
        source.resume()
        return source
    }
    defer { listeners.forEach { $0.cancel() } }
    var status: Int32 = 0
    var ended = false
    var active = ""
    var step = 0
    defer {
        if !ended {
            kill(pid, SIGKILL)
            while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
        }
    }
    let expires = ProcessInfo.processInfo.systemUptime + 8 * 3600
    while true {
        let returned = waitpid(pid, &status, WNOHANG)
        if returned == pid { ended = true; break }
        if returned < 0 && errno != EINTR { ended = true; throw ReviewProblem.message("Lost OMP session.") }
        try require(ProcessInfo.processInfo.systemUptime < expires, "Session expired. Open omp again.")
        try dispatch(desk, inbox, &active)
        if stop.wait(timeout: .now() + .milliseconds(40)) == .success {
            try desk.project.audit("interrupted")
            throw ReviewProblem.message("Review session interrupted.")
        }
        try advance(desk, inbox, active, &step) {
            // An input, terminal exit or shutdown during the private checks takes priority.
            if stop.wait(timeout: .now()) == .success {
                stop.signal()
                return false
            }
            guard !exists(inbox.appendingPathComponent("request")),
                  ProcessInfo.processInfo.systemUptime < expires else { return false }
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { ended = true }
            return result == 0
        }
        if ended { break }
    }
    try require(status == 0, "OMP exited before completing the session.")
    try desk.checkpoint()
    try desk.project.audit("close")
}
