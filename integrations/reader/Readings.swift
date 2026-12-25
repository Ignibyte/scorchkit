import Foundation

// These are separate readings of a finished status projection. No role receives a tool,
// another model's answer, a project path, a pasted prompt, or a workflow assignment.
enum ReaderRole: String, CaseIterable, Codable {
    case manager = "Manager", tenant = "Tenancy", session = "Session"
    case audit = "Audit", build = "Build", close = "Closing"

    var file: String {
        let key = self == .tenant ? "TENANT" : self == .close ? "CLOSE" : rawValue.uppercased()
        return "skills/" + key + ".md"
    }

    var question: String {
        switch self {
        case .manager: return "What is unresolved and which evidence is missing?"
        case .tenant: return "What does the recorded tenant boundary evidence establish?"
        case .session: return "What does the recorded sign-out evidence establish?"
        case .audit: return "Is event coverage established by the recorded audit evidence?"
        case .build: return "Does the recorded evidence establish a release and inventory match?"
        case .close: return "What in the saved panel and control status prevents closure?"
        }
    }
}

// Every string from the record in this projection is a closed enum from the Rust reader.
// In particular, do not send observation dates, private IDs, imported opinions or their text.
func readingSummary(_ view: Display) throws -> String {
    guard view.source == "synthetic", let f = view.record, let open = f.open_cases,
          let saved = f.saved_cases else {
        throw ReviewProblem.message("Live readings require a fictional record with known case counts. Nothing sent.")
    }
    let counts = "Fictional revision \(f.revision_label), snapshot \(f.snapshot_label). Open cases \(open) of \(saved) saved."
    let proof = "Verified controls \(f.verified_controls) of \(f.controls.count). No release approval."
    let pending = "Results pending \(f.results_pending.map(String.init) ?? "unknown")."
    let rows = f.controls.map { "\($0.control) \($0.outcome)" + ($0.disputed ? " disputed." : ".") }
    let panel = f.panel.map {
        "Recorded specialist replies \($0.returned) of \($0.assigned). Closing opinion \($0.closing)."
    } ?? "No specialist panel supplied."
    let brief = "\(counts) \(proof) \(pending)\n" + rows.joined(separator: " ") + "\n" + panel
    try require(brief.utf8.count <= 768 && brief.utf8.allSatisfy { $0 == 10 || (32...126).contains($0) },
                "Cannot share this summary.")
    return brief
}

struct Opinion: Codable {
    let open_cases, verified_controls: Int
    let release_approved: Bool
    let explanation: String

    var valid: Bool {
        (0...1_000_000).contains(open_cases) && (0...4).contains(verified_controls) &&
        ReaderText.valid(explanation)
    }

    func conflicts(_ facts: Facts) -> [String] {
        var fields = [String]()
        if open_cases != facts.open_cases { fields.append("open cases") }
        if verified_controls != facts.verified_controls { fields.append("verified controls") }
        if release_approved { fields.append("approval") }
        return fields
    }
}

enum ReaderText {
    static func valid(_ text: String) -> Bool {
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && text.utf8.count <= 256 &&
        text.utf8.allSatisfy { (32...126).contains($0) } &&
        text.range(of: #"[/\\@<>\x60]|[A-Za-z0-9_-]{32,}|\w+\.\w{2,}\b"#, options: .regularExpression) == nil
    }
}

struct Counts: Codable {
    struct Prompt: Codable { let cached_tokens: Int? }
    let prompt_tokens, completion_tokens: Int
    let prompt_tokens_details: Prompt?

    var valid: Bool {
        (0...1_048_576).contains(prompt_tokens) && (0...Blackfrost.outputTokens).contains(completion_tokens) &&
        (0...prompt_tokens).contains(prompt_tokens_details?.cached_tokens ?? 0)
    }

    // USD per million tokens from the Blackfrost catalog on 20 December 2026 UTC.
    func description(for model: String) -> String {
        let tokens = "\(prompt_tokens) in, \(completion_tokens) out"
        guard let cached = prompt_tokens_details?.cached_tokens else {
            return tokens + ". Cached input and estimate unknown."
        }
        let detail = tokens + ", \(cached) cached"
        guard model == Blackfrost.Model.flash1214.rawValue else {
            return detail + ". Historical rate and estimate unknown."
        }
        let cost = Double(prompt_tokens - cached) * 0.40 + Double(cached) * 0.04 + Double(completion_tokens) * 1.50
        return detail + ". Estimated USD " +
            String(format: "%.8f", locale: Locale(identifier: "en_US_POSIX"), cost / 1_000_000) + "."
    }
}

enum ReaderState: String, Codable {
    case waiting, requesting, answered, declined, interrupted, unavailable, denied
    case timeout = "timed out", limited = "budget exhausted", failed
    var pending: Bool { self == .waiting || self == .requesting }
}

struct Reading: Codable {
    let role: ReaderRole
    let skill: String
    var state = ReaderState.waiting
    var reason: String?
    var started: Date?
    var observed: Date?
    var opinion: Opinion?
    var usage: Counts?

    mutating func end(_ outcome: ReaderState, _ note: String? = nil) {
        state = outcome
        reason = note
        observed = Date()
    }

    var valid: Bool {
        isDigest(skill) && (reason.map(ReaderText.valid) ?? true) &&
        (opinion?.valid ?? true) && (usage?.valid ?? true) &&
        (state == .answered) == (opinion != nil) && state.pending == (observed == nil) &&
        (started != nil || (state != .answered && state != .requesting && usage == nil))
    }
}

struct ReadingRound: Codable {
    let source, label, release, model, summary: String
    let created: Date
    var readings: [Reading]
    var withdrawn = false

    var valid: Bool {
        isDigest(source) && isDigest(summary) && isLabel(label) && isVersion(release) &&
        Blackfrost.Model(rawValue: model) != nil && (1...6).contains(readings.count) &&
        Set(readings.map(\.role)).count == readings.count && readings.allSatisfy(\.valid)
    }

    mutating func finishWaiting(_ state: ReaderState, _ reason: String) {
        for i in readings.indices where readings[i].state.pending { readings[i].end(state, reason) }
    }
}

struct ReadingHistory: Codable {
    let schema: Int
    let project: String
    var limit = 12
    var rounds = [ReadingRound]()

    var attempts: Int {
        let day = floor(Date().timeIntervalSince1970 / 86400)
        return rounds.flatMap(\.readings).compactMap(\.started).filter {
            floor($0.timeIntervalSince1970 / 86400) >= day
        }.count
    }

    var budget: String {
        "Today \(attempts)/\(limit) requests UTC. Reserve USD 0.003 each. Actual charge unknown."
    }

    func valid(_ location: String) -> Bool {
        schema == 1 && project == location && (0...12).contains(limit) &&
        rounds.count <= 96 && rounds.allSatisfy(\.valid)
    }
}

// Keep the guard outside the report folder so losing a report cannot reset the allowance.
// A crash during atomic replacement can leave either the old or new complete version.
private struct HistoryHead: Codable {
    let previous: String?
    let next: String
}

extension Project {
    private func historyPaths() throws -> (URL, URL) {
        try secureFolder(root)
        let folder = root.appendingPathComponent("reports")
        let state = root.appendingPathComponent("state")
        try secureFolder(folder)
        try secureFolder(state)
        return (folder.appendingPathComponent("readings.json"), state.appendingPathComponent("reading-head.json"))
    }

    func readingHistory() throws -> ReadingHistory {
        let (url, guardFile) = try historyPaths()
        if !exists(url) && !exists(guardFile) { return ReadingHistory(schema: 1, project: index.location) }
        let data = try privateFile(url)
        let head = try JSONDecoder().decode(HistoryHead.self, from: privateFile(guardFile))
        let actual = digest(data)
        try require(head.next == actual || head.previous == actual, "Reading history changed.")
        let saved = try JSONDecoder().decode(ReadingHistory.self, from: data)
        try require(saved.valid(index.location), "Reading history unavailable. Restore a trusted copy.")
        return saved
    }

    func writeHistory(_ history: ReadingHistory) throws {
        try require(history.valid(index.location), "Reading state rejected. No new request.")
        let (url, guardFile) = try historyPaths()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(history)
        try require(data.count <= inputLimit, "Reading history full.")
        let next = digest(data)
        let prior = exists(url) ? try digest(privateFile(url)) : nil
        try require((prior != nil) == exists(guardFile), "Incomplete reading history.")
        try store(HistoryHead(previous: prior, next: next), guardFile)
        try data.write(to: url, options: .atomic)
        try store(HistoryHead(previous: nil, next: next), guardFile)
    }
}
