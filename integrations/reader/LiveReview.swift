import Foundation

private struct Permission {
    let code = String(UUID().uuidString.prefix(8))
    let expires = ProcessInfo.processInfo.systemUptime + 180
    let approval: String
    let summary: String
    var round: ReadingRound
}

// Only the terminal loop changes the journal. It also owns the project's exclusive lock.
// Consent is intentionally memory-only. A durable intent is never a reason to retry.
final class LiveReview {
    let project: Project
    private var proposal: Permission?
    private var accepted: Permission?
    private var index: Int?
    private var flight: ReadingRequest?
    private var after: TimeInterval = 0
    private(set) var history: ReadingHistory?
    private(set) var damaged = false
    var following = false
    var active: Bool { accepted != nil }
    var current: String { project.index.selected }

    init(_ project: Project) {
        self.project = project
        do {
            var log = try project.readingHistory()
            let pending = log.rounds.indices.filter { log.rounds[$0].readings.contains { $0.state.pending } }
            if !pending.isEmpty {
                try project.audit("reader-recover")
                for i in pending { log.rounds[i].finishWaiting(.interrupted, "Previous session ended") }
                try project.writeHistory(log)
            }
            history = log
        } catch { damaged = true }
    }

    func abort() {
        flight?.cancel()
        flight = nil
        accepted = nil
        proposal = nil
        index = nil
        damaged = true
    }

    private func journal() throws -> ReadingHistory {
        guard let log = history, !damaged else {
            throw ReviewProblem.message("Reading history unavailable. Live access disabled. Local records remain available.")
        }
        return log
    }

    private func save(_ log: ReadingHistory) throws {
        do {
            try project.writeHistory(log)
            history = log
        } catch {
            abort()
            throw ReviewProblem.message("Cannot save reading progress. Live access stopped.")
        }
    }

    func setLimit(_ amount: Int) throws -> String {
        try require((0...12).contains(amount), "Use a daily limit between 0 and 12 requests.")
        var log = try journal()
        try project.audit("reader-limit")
        log.limit = amount
        try save(log)
        return log.budget
    }

    func stop(_ reason: String = "Operator stopped reading") throws {
        let completed = flight?.cancel()
        flight = nil
        accepted = nil
        proposal = nil
        defer { index = nil }
        guard let i = index else { return }
        var log = try journal()
        if let response = completed {
            try log.rounds[i].receive(response)
        }
        log.rounds[i].finishWaiting(.interrupted, reason)
        try save(log)
        try project.audit("reader-interrupt", log.rounds[i].source)
    }

    func withdraw() throws {
        try stop("Sharing withdrawn")
        var log = try journal()
        let id = try project.index.saved[current]?.identity()
        for i in log.rounds.indices where log.rounds[i].source == id {
            log.rounds[i].withdrawn = true
        }
        try project.audit("reader-withdraw", id)
        try save(log)
    }

    func preview(_ roles: [ReaderRole], _ view: Preview) throws -> [String] {
        try require(!active, "A round is running. Use “readings” or “stop readers”.")
        try stop("Replaced preview")
        let log = try journal()
        try require(log.rounds.count < 96, "Reading history full. No new requests.")
        let brief = try readingSummary(view.view)
        guard let source = project.index.saved[current], source.fixture else {
            throw ReviewProblem.message("Only fictional summaries are eligible.")
        }
        let rows = try roles.map { role -> Reading in
            guard let pin = releaseFiles[role.file] else { throw ReviewProblem.message("Role unavailable.") }
            return Reading(role: role, skill: pin)
        }
        let draft = ReadingRound(source: try source.identity(), label: current, release: releaseName,
                                 model: Blackfrost.model, summary: digest(Data(brief.utf8)),
                                 created: Date(), readings: rows)
        try project.audit("reader-preview", draft.source)
        return try offer(Permission(approval: view.approval_id, summary: brief, round: draft))
    }

    private func offer(_ pending: Permission) throws -> [String] {
        let log = try journal()
        let roles = pending.round.readings.filter { $0.state == .waiting }.map(\.role)
        proposal = pending
        let excluded = pending.round.readings.filter { $0.state == .declined }.map { $0.role.rawValue }
        var lines = ["Private preview. Nothing sent. " + Blackfrost.audience,
                     "Audience: " + roles.map(\.rawValue).joined(separator: ", ")]
        if !excluded.isEmpty { lines.append("Declined: " + excluded.joined(separator: ", ")) }
        lines += pending.summary.components(separatedBy: "\n")
        lines += roles.map { $0.rawValue + "  " + $0.question }
        let allowance = roles.count == 1 ? "One request" : "Up to \(roles.count) requests"
        lines.append(Blackfrost.formatNotice)
        lines.append("Only these facts and fixed questions. \(allowance), \(Blackfrost.outputTokens) output tokens each.")
        lines.append(log.budget)
        lines.append("Use “decline ROLE” or “withdraw”. With permission type “share \(pending.code)” within 3 minutes.")
        return lines
    }

    func decline(_ role: ReaderRole) throws -> [String] {
        guard let draft = proposal, !active,
              let j = draft.round.readings.firstIndex(where: { $0.role == role && $0.state == .waiting }) else {
            throw ReviewProblem.message("Choose a waiting role from a private preview first.")
        }
        proposal = nil
        var log = try journal()
        var round = draft.round
        round.readings[j].end(.declined, "Withheld by operator")
        // The closing role requires every specialist reply. Never hand another role a refused question.
        if role != .manager && role != .close,
           let last = round.readings.firstIndex(where: { $0.role == .close && $0.state == .waiting }) {
            round.readings[last].end(.unavailable, "Specialist did not answer")
        }
        try project.audit("reader-decline", round.source)
        if let i = index { log.rounds[i] = round }
        else { index = log.rounds.count; log.rounds.append(round) }
        try save(log)
        guard round.readings.contains(where: { $0.state == .waiting }) else {
            index = nil
            return [role.rawValue + " declined. Withheld by operator. Nothing sent."]
        }
        return try offer(Permission(approval: draft.approval, summary: draft.summary, round: round))
    }

    private func recheck(_ permission: Permission) throws {
        let r = permission.round
        let (source, bytes) = try project.original(current)
        try require(current == r.label && source.fixture && (try source.identity()) == r.source &&
                    r.release == releaseName && r.model == Blackfrost.model, "Approval expired. Nothing sent.")
        let data = try project.invoke(source, bytes, ["--approve", permission.approval])
        let approved = try JSONDecoder().decode(Display.self, from: data)
        try require(try readingSummary(approved) == permission.summary, "Summary changed. Nothing sent.")
    }

    func confirm(_ code: String) throws {
        guard let draft = proposal else { throw ReviewProblem.message("No current preview. Nothing sent.") }
        proposal = nil
        do {
            try require(code.uppercased() == draft.code && ProcessInfo.processInfo.systemUptime < draft.expires,
                        "Invalid or expired confirmation. Preview again. Nothing sent.")
            try recheck(draft)
        } catch {
            try stop("Confirmation expired or invalid")
            throw error
        }
        var log = try journal()
        var round = draft.round
        try project.audit("reader-confirm", round.source)
        if log.attempts + round.readings.filter({ $0.state == .waiting }).count > log.limit {
            round.finishWaiting(.limited, "Daily project limit")
        }
        if let i = index { log.rounds[i] = round }
        else { index = log.rounds.count; log.rounds.append(round) }
        try save(log)
        if round.readings.contains(where: { $0.state == .waiting }) {
            accepted = draft
            after = 0
        } else { index = nil }
    }

    // Process at most one transition on each tick. Polling never initiates an unconfirmed round.
    func advance(maySend: () -> Bool) throws -> Bool {
        guard let approved = accepted, let i = index,
              ProcessInfo.processInfo.systemUptime >= after else { return false }
        var log = try journal()
        var round = log.rounds[i]
        if let request = flight {
            guard let response = request.poll() else { return false }
            flight = nil
            try round.receive(response)
            if response.state != .answered {
                round.finishWaiting(.interrupted, "Stopped after unresolved response")
            }
            after = ProcessInfo.processInfo.systemUptime + 0.8
        } else if let j = round.readings.firstIndex(where: { $0.state == .waiting }) {
            guard maySend() else { return false }
            if ProcessInfo.processInfo.systemUptime >= approved.expires {
                try stop("Confirmation expired")
                return true
            }
            try recheck(approved)
            let next = round.readings[j]
            let file = project.package.release.appendingPathComponent(next.role.file)
            try require(try fileDigest(file) == next.skill, "Role changed. Reading stopped.")
            guard log.attempts < log.limit else {
                log.rounds[i].finishWaiting(.limited, "Daily project limit")
                try save(log)
                index = nil
                accepted = nil
                return true
            }
            guard maySend() else { return false }
            try project.audit("reader-credential", round.source)
            guard let credential = try? Credential.load() else {
                log.rounds[i].finishWaiting(.unavailable, "Reader credential unavailable")
                try save(log)
                index = nil
                accepted = nil
                return true
            }
            let req = try Blackfrost.request(next.role, summary: approved.summary, key: credential)
            let before = log
            round.readings[j].state = .requesting
            round.readings[j].started = Date()
            log.rounds[i] = round
            try save(log)
            try project.audit("reader-request-" + next.role.rawValue, round.source)
            guard maySend(), ProcessInfo.processInfo.systemUptime < approved.expires else {
                // The request was never started. Restore the reservation while the lock is held.
                try save(before)
                try project.audit("reader-unsent", round.source)
                return false
            }
            flight = ReadingRequest(req)
            return true
        }
        log.rounds[i] = round
        try save(log)
        try project.audit("reader-outcome", round.source)
        if !round.readings.contains(where: { $0.state.pending }) {
            accepted = nil
            index = nil
        }
        return true
    }
}

private extension ReadingRound {
    mutating func receive(_ response: Blackfrost.Result) throws {
        guard let row = readings.firstIndex(where: { $0.state == .requesting }) else {
            throw ReviewProblem.message("Missing request.")
        }
        readings[row].opinion = response.opinion
        readings[row].usage = response.usage
        readings[row].end(response.state, response.reason)
    }
}
