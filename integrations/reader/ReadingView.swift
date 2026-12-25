import Foundation

extension LiveReview {
    private func role(_ name: String) -> ReaderRole? {
        switch name {
        case "tenant": return .tenant
        case "close", "closer": return .close
        default: return ReaderRole.allCases.first { $0.rawValue.lowercased() == name }
        }
    }

    private func records() throws -> [ReadingRound] {
        guard let data = history, !damaged, let id = try project.index.saved[current]?.identity() else {
            throw ReviewProblem.message("Live readings unavailable. Your saved report is still local.")
        }
        return data.rounds.filter { $0.source == id }
    }

    func hint() -> String {
        guard let rounds = try? records() else { return "Live history unavailable. Local report only." }
        guard let last = rounds.last else { return "Live readers off. Try “preview manager” or “preview panel”." }
        if last.withdrawn { return "Sharing withdrawn. Prior readings hidden." }
        let n = last.readings.filter { $0.state == .answered }.count
        let state = active ? "Reading now" : "Saved live round"
        return "\(state) \(rounds.count) · \(n)/\(last.readings.count) answered. Type “readings” for details."
    }

    func display(_ view: Preview, number: Int? = nil, role: ReaderRole? = nil) throws -> [String] {
        let list = try records()
        let ordinal = number ?? list.count
        guard let log = history, ordinal >= 1, ordinal <= list.count, let facts = view.view.record else {
            return ["No live readings for this review. Type “preview panel” to inspect the proposed summary."]
        }
        let result = list[ordinal - 1]
        if result.withdrawn { return ["Sharing withdrawn. Prior readings hidden."] }
        try require(result.summary == digest(Data(try readingSummary(view.view).utf8)), "Reading source mismatch.")
        let selected = result.readings.filter { role == nil || role == $0.role }
        guard !selected.isEmpty else { return ["That role was not requested in this round."] }
        let timestamp = ISO8601DateFormatter()
        let answered = selected.filter { $0.state == .answered }.count
        let header = "Round \(ordinal)/\(list.count) · \(answered)/\(selected.count) answered · Blackfrost / \(result.model)"
        var lines = [header + (result.release == releaseName ? "" : " · earlier build")]
        for row in selected {
            var line = "\(row.role.rawValue)  \(row.state.rawValue)"
            if let reason = row.reason { line += "  " + reason }
            if let reply = row.opinion {
                let diff = reply.conflicts(facts)
                line += diff.isEmpty ? "  Counts and decision agree" : "  Disagrees on " + diff.joined(separator: ", ")
            }
            lines.append(line)
        }
        for row in selected {
            guard row.opinion != nil || row.observed != nil else { continue }
            let time = row.observed.map { timestamp.string(from: $0) } ?? "unknown"
            if selected.count > 1 { lines.append("\(row.role.rawValue) / \(row.state.rawValue) / \(time)") }
            if let answer = row.opinion {
                lines.append("Opinion: " + answer.explanation)
                lines.append("Claims \(answer.open_cases) open, \(answer.verified_controls) verified, approval \(answer.release_approved).")
            }
            lines.append(row.usage?.description(for: result.model) ?? "Usage and charge unknown.")
            if selected.count == 1 { lines.append("Observed \(time). Client report only. No release approval.") }
        }
        if selected.count > 1 { lines.append("Client observations only. No release approval.") }
        lines.append(log.budget)
        lines.append("Type “readings Manager”, “readings 1”, “show source”, “stop readers” or “withdraw”.")
        lines.append("Created \(timestamp.string(from: result.created)) · Review \(result.label) · Build \(result.release)")
        return lines
    }

    // Only the explicit single-use confirmation is allowed to schedule any work.
    func command(_ text: String, _ view: Preview) throws -> [String]? {
        let request = text.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let words = request.components(separatedBy: " ")
        if words.first == "share" {
            try confirm(words.count == 2 ? words[1] : "")
            following = active
            return try display(view)
        }
        if words.first == "decline" {
            guard words.count == 2, let name = role(words[1]) else {
                return ["Specify a role from the preview. Nothing sent."]
            }
            return try decline(name)
        }
        if words.first == "preview" || words.first == "ask" {
            if words.count >= 2 {
                if words[1] == "panel" { return try preview(ReaderRole.allCases, view) }
                if words[1] == "deepseek" { return try preview([.manager], view) }
                if let one = role(words[1]), one != .close { return try preview([one], view) }
            }
            return ["Try “preview manager” or “preview panel”. Closing follows specialist answers."]
        }
        if words.first == "readings" || request == "live status" || request == "progress" {
            let choice = words.first == "readings" ? Array(words.dropFirst()) : []
            let number = choice.first.flatMap { Int($0) }
            let wanted = choice.last.flatMap { role($0) }
            guard choice.count == (number == nil ? 0 : 1) + (wanted == nil ? 0 : 1) else {
                return ["Try “readings”, “readings Manager” or “readings 1 Audit”."]
            }
            following = active && choice.isEmpty
            return try display(view, number: number, role: wanted)
        }
        return nil
    }
}
