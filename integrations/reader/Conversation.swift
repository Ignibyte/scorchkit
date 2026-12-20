import Foundation

private func words(_ s: String) -> String {
    s.replacingOccurrences(of: "_", with: " ")
}

private func summary(_ facts: Facts) -> [String] {
    let total = facts.controls.count
    let open = facts.open_cases.map(String.init) ?? "unknown"
    let saved = facts.saved_cases.map(String.init) ?? "unknown"
    let verified = "\(facts.verified_controls) of \(total) controls verified"
    var lines = [
        "Cases: \(open) open, \(saved) saved. \(verified).",
        "Decision: \(words(facts.decision)). Next: \(words(facts.next))."
    ]
    if let panel = facts.panel {
        lines.append("Saved panel: \(panel.returned) of \(panel.assigned) specialists replied. Closing review: \(words(panel.closing)).")
        if panel.superseded > 0 { lines.append("Superseded assignments: \(panel.superseded).") }
    } else { lines.append("No saved specialist panel.") }
    if facts.saved_cases == nil { lines.append("No case export supplied. Processing is unknown.") }
    else if facts.results_pending == nil { lines.append("Processing is unknown. No pass can be inferred.") }
    if facts.results_pending == true { lines.append("Results are still pending.") }
    let missing = facts.controls.filter { $0.outstanding != nil || $0.unanswered != nil || $0.disputed }
    if !missing.isEmpty {
        lines.append("Evidence gaps: " + missing.map(\.control).joined(separator: ", ") + ".")
    }
    lines.append("No release approval. Type “show source” for the local report.")
    return lines
}

private struct Checkpoint: Codable {
    let schema: Int
    let location, selected: String
    let sources: [String: String]
}

extension Source {
    func identity() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return digest(try encoder.encode(self))
    }
}

final class Conversation {
    let project: Project
    let live: LiveReview
    var label: String { project.index.selected }

    init(_ project: Project) {
        self.project = project
        live = LiveReview(project)
    }

    private var lastSession: URL { project.root.appendingPathComponent("state/last.json") }

    func checkpoint() throws {
        try secureFolder(lastSession.deletingLastPathComponent())
        let index = project.index
        let saved = try index.saved.mapValues { try $0.identity() }
        try store(Checkpoint(schema: 1, location: index.location, selected: index.selected,
                             sources: saved), lastSession)
    }

    private func changes() throws -> String {
        guard exists(lastSession) else { return "No prior session is available for comparison." }
        try secureFolder(lastSession.deletingLastPathComponent())
        let previous = try JSONDecoder().decode(Checkpoint.self, from: privateFile(lastSession))
        try require(previous.schema == 1 && previous.location == project.index.location &&
                    previous.sources[previous.selected] != nil && previous.sources.count <= 128 &&
                    previous.sources.keys.allSatisfy(isLabel) && previous.sources.values.allSatisfy(isDigest),
                    "The previous project or checkpoint differs.")
        let same = try previous.sources[previous.selected] == project.index.saved[label]?.identity()
        let added = project.index.saved.keys.filter { previous.sources[$0] == nil }.count
        let prior = previous.selected == label ? "Same selection." : "The selection changed."
        return prior + (same ? " Same source." : " Different source.") + " New records since closing OMP: \(added)."
    }

    func title(_ preview: Preview) -> [String] {
        let view = preview.view
        var lines = ["ScorchKit \(releaseName)  /  \(project.index.name)  /  Review \(label)  /  \(view.source)"]
        if let facts = view.record {
            lines.append("Revision \(facts.revision_label)   Snapshot \(facts.snapshot_label)   Observed \(facts.observed_at ?? "unknown")   \(view.freshness)")
        }
        return lines
    }

    var choices: String {
        "Reviews: " + project.index.saved.keys.sorted().joined(separator: ", ") +
            ". Type “switch to A” or “switch to B”."
    }

    func reply(_ request: String) throws -> [String] {
        live.following = false
        try require(request.utf8.count <= 2048, "Question too long. Nothing sent.")
        // Withdrawal must still work if the original record has disappeared.
        if request.lowercased() == "withdraw" {
            try live.withdraw()
            return ["Sharing withdrawn for this source. Earlier readings hidden. Already sent data cannot be recalled."]
        }
        if ["stop readers", "cancel"].contains(request.lowercased()) {
            try live.stop()
            return ["Reading stopped. No automatic retries. Type “readings” for the saved progress."]
        }
        let phrase = request.lowercased().split(whereSeparator: {
            !$0.isLetter && !$0.isNumber && $0 != "-" && $0 != "_"
        }).map(String.init)
        let tokens = Set(phrase)
        func has(_ options: String...) -> Bool { !tokens.isDisjoint(with: options) }
        let switching = has("switch", "select", "choose", "load") || ["change", "use"].contains(phrase.first)
        let names = ["empty": "A", "panel": "B", "unavailable": "NONE"]
        var targets = Set<String>()
        var unknown = false
        for (i, part) in phrase.enumerated() {
            let before = i > 0 ? phrase[i-1] : ""
            let after = i+1 < phrase.count ? phrase[i+1] : ""
            let named = before == "review" || after == "review"
            if let sample = names[part], named || switching && i == phrase.count - 1 {
                targets.insert(sample)
            } else if before == "review" && !["is","was","has","and","are","do","am","did","can",
                         "what","who","how","which","evidence","status","source","report","since",
                         "in","for","with","please","still","open","today","now"].contains(part) {
                if project.index.saved[part.uppercased()] != nil { targets.insert(part.uppercased()) }
                else { unknown = true }
            } else if (switching && ["switch","to","select","choose","use","load"].contains(before) ||
                        i == 1 && before == "open" && phrase.count == 2) &&
                       project.index.saved[part.uppercased()] != nil {
                targets.insert(part.uppercased())
            }
        }
        if unknown || targets.count > 1 || switching && targets.isEmpty {
            return ["No change. Choose one saved review by its label.", choices]
        }
        let changed = !targets.isEmpty
        if let target = targets.first {
            try live.stop("Review changed")
            try project.select(target)
        }
        let preview = try project.load(label)
        let start = title(preview)
        if !changed, let lines = try live.command(request, preview) {
            return start + lines
        }
        let hint = "Ask what is unresolved, who replied, or type “show source” or “help”."
        if has("source","report","proof") && !has("missing","need","needed") {
            return start + preview.screen.split(separator: "\n").map(String.init) +
                ["Local status projection from ScorchKit. Use “status” to return."]
        }
        if has("help","commands","skills","reviews","roles") && !changed {
            return start + [
                choices,
                "What is still open?    Show the status report.    What evidence is missing?",
                "Roles: Manager, Tenancy, Session, Audit, Build, Closing reviewer.",
                "Saved replies and signed checks are different. Only ScorchKit computes the decision.",
                live.hint(),
                "Preview a role, decline ROLE, or share the displayed code. Only fictional summaries are eligible.",
                "Use “readings” for live results, “stop readers” to stop, “withdraw” to hide prior readings or /quit to exit."
            ]
        }
        guard let facts = preview.view.record else {
            return start + ["Record unavailable. Case and control counts are unknown.", choices]
        }
        let requested = Set(phrase.map { $0.uppercased() })
        let detail = facts.controls.filter { requested.contains($0.control) ||
            ($0.control == "TENANT" && has("tenancy")) }
        let specific = !detail.isEmpty || has("missing","gaps","controls","evidence","unexamined")
        var body = start
        for item in preview.view.readings where !item.disagreements.isEmpty {
            body.append("Saved " + item.role + " (" + words(item.state) + ") disagrees on " +
                        item.disagreements.map(words).joined(separator: ", ") + ".")
        }
        if request.isEmpty || changed || has("reviewers","answered","replied","status","live") {
            body.append(live.hint())
        }
        if has("restart","changed","since","yesterday") {
            body.append(try changes())
        }
        body += summary(facts)
        if has("who","agents","reviewers","answered","replied","specialists") {
            if let panel = facts.panel, panel.returned == panel.assigned, panel.assigned == 4 {
                body.append("Saved replies from Tenancy, Session, Audit and Build. These are opinions.")
            } else {
                body.append("The summary cannot identify individual replies beyond the recorded panel and gaps.")
            }
        }
        if specific {
            for c in detail.isEmpty ? facts.controls : detail {
                let reasons = [c.outstanding, c.exclusion, c.unanswered, c.disputed ? "disputed" : nil]
                    .compactMap { $0 }.map(words)
                body.append(c.control + "  " + words(c.outcome) +
                            (reasons.isEmpty ? "" : "  /  " + reasons.joined(separator: ", ")))
            }
        }
        if request.isEmpty || changed { body += [choices, hint] }
        if !changed && !specific && !request.isEmpty &&
            !has("open","reviewing","unresolved","status","who","agents","reviewers","answered","replied",
                 "specialists","restart","changed","since","yesterday","approval","close","closed","review",
                 "decision","cases","left","last","project","record","snapshot","pending","verified") {
            return start + ["I can only explain the selected saved review here.", hint]
        }
        return body
    }
}
