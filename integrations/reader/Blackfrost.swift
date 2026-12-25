import Foundation

// One text-only request, to one origin. This adapter implements no tool, retry, redirect,
// or model substitution protocol. A new session isolates each role and each reading.
enum Blackfrost {
    // Keep earlier pins for journal attribution. Only the selected model can be requested.
    enum Model: String {
        case flash = "DeepSeek-V4.1-Flash"
        case flash1214 = "DeepSeek-V4.1-Flash-1214-Derisked"
    }
    static let model = Model.flash1214.rawValue
    static let audience = "Blackfrost / " + model
    static let endpoint = "https://blackfrostai.com/api/v1/chat/completions"
    static let outputTokens = 512
    private static let effort = "none"
    static let formatNotice = "Requesting a short JSON object with reasoning effort set to \(effort)."

    static func request(_ role: ReaderRole, summary: String, key: String) throws -> URLRequest {
        guard let url = URL(string: endpoint) else { throw ReviewProblem.message("Provider unavailable.") }
        let prompt = """
        Read this fictional quality report as the \(role.rawValue) reviewer. Use only these facts. No tools. \
        \(role.question) Reply with only one JSON object with open_cases (integer), verified_controls (integer), \
        release_approved (boolean), explanation (one sentence answering the role question in 8 to 16 words). \
        Use only English letters and spaces ending with a period in the explanation. \
        No other fields, names, commands or links.
        \(summary)
        """
        let body = try JSONSerialization.data(withJSONObject: [
            "model": model, "messages": [["role":"user", "content":prompt]],
            "response_format": ["type":"json_object"], "reasoning_effort": effort, "max_tokens": outputTokens
        ])
        try require(body.count <= 2048, "Reading request too large.")
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 25)
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("Bearer " + key, forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        return req
    }

    struct Result {
        let state: ReaderState
        var reason: String?
        var opinion: Opinion?
        var usage: Counts?
    }

    static func decode(_ raw: Data) -> Result {
        guard let obj = try? JSONSerialization.jsonObject(with: raw) as? [String:Any],
              obj["model"] as? String == model else {
            return Result(state: .failed, reason: "Model or response mismatch")
        }
        var usage: Counts?
        if let input = obj["usage"] as? [String:Any],
           let bytes = try? JSONSerialization.data(withJSONObject: input),
           let counts = try? JSONDecoder().decode(Counts.self, from: bytes), counts.valid {
            usage = counts
        }
        let invalid = Result(state: .failed, reason: "Unexpected response", usage: usage)
        guard let choices = obj["choices"] as? [[String:Any]], choices.count == 1 else { return invalid }
        let item = choices[0]
        let finish = item["finish_reason"] as? String
        if finish == "content_filter" { return Result(state: .denied, reason: "Provider policy", usage: usage) }
        // An exhausted response can lack an assistant message entirely.
        // Only an explicit finish reason establishes a cutoff, never the counters.
        let cutoff = Result(state: .failed, reason: "Provider reported a length limit", usage: usage)
        guard let message = item["message"] as? [String:Any], message["role"] as? String == "assistant",
              message["function_call"] == nil, message["tool_calls"] == nil else {
            return finish == "length" ? cutoff : invalid
        }
        if let refusal = message["refusal"] as? String, !refusal.isEmpty {
            return Result(state: .declined, reason: ReaderText.valid(refusal) ? refusal : "Provider refusal", usage: usage)
        }
        if finish == "length" { return cutoff }
        guard finish == "stop", let text = message["content"] as? String, text.utf8.count <= 1024,
              let bytes = text.data(using: .utf8),
              let fields = try? JSONSerialization.jsonObject(with: bytes) as? [String:Any],
              Set(fields.keys) == ["open_cases", "verified_controls", "release_approved", "explanation"],
              let value = try? JSONDecoder().decode(Opinion.self, from: bytes), value.valid else {
            return Result(state: .failed, reason: "Incomplete or invalid answer", usage: usage)
        }
        return Result(state: .answered, opinion: value, usage: usage)
    }
}

// URLSession delivers the buffer and completion callbacks serially. Only the single
// result crosses to the terminal loop, protected by the lock. Never persist raw HTTP.
final class ReadingRequest: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var outcome: Blackfrost.Result?
    private var data = Data()
    private let maxSize = 65536
    private var task: URLSessionDataTask?
    private let ends = ProcessInfo.processInfo.systemUptime + 35

    init(_ request: URLRequest) {
        super.init()
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.connectionProxyDictionary = [:]
        config.waitsForConnectivity = false
        config.timeoutIntervalForRequest = 25
        config.timeoutIntervalForResource = 30
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        task = session.dataTask(with: request)
        task?.resume()
        session.finishTasksAndInvalidate()
    }

    @discardableResult
    func cancel() -> Blackfrost.Result? {
        let completed = lock.withLock {
            let reply = outcome
            if reply == nil { outcome = .init(state: .interrupted, reason: "Reading cancelled") }
            return reply
        }
        task?.cancel()
        return completed
    }

    func poll() -> Blackfrost.Result? {
        if ProcessInfo.processInfo.systemUptime >= ends {
            finish(.init(state: .timeout, reason: "Reader deadline"))
            cancel()
        }
        return lock.withLock { outcome }
    }

    private func finish(_ result: Blackfrost.Result) {
        lock.withLock { if outcome == nil { outcome = result } }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        finish(.init(state: .denied, reason: "Redirect refused"))
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            completionHandler(.performDefaultHandling, nil)
        } else {
            finish(.init(state: .denied, reason: "Unexpected authentication request"))
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse, http.url?.absoluteString == Blackfrost.endpoint else {
            finish(.init(state: .denied, reason: "Unexpected endpoint"))
            return completionHandler(.cancel)
        }
        switch http.statusCode {
        case 200 where http.mimeType == "application/json" && http.expectedContentLength <= maxSize:
            return completionHandler(.allow)
        case 401, 403: finish(.init(state: .denied, reason: "Provider denied access"))
        case 402: finish(.init(state: .limited, reason: "Provider spending limit"))
        case 429: finish(.init(state: .unavailable, reason: "Rate limited"))
        default: finish(.init(state: .unavailable, reason: "Provider unavailable or invalid response"))
        }
        completionHandler(.cancel)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard data.count <= maxSize - self.data.count else {
            finish(.init(state: .failed, reason: "Response too large"))
            return dataTask.cancel()
        }
        self.data.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if (error as? URLError)?.code == .timedOut {
            finish(.init(state: .timeout, reason: "Reader deadline"))
        } else if error != nil {
            finish(.init(state: .unavailable, reason: "Connection unavailable"))
        } else { finish(Blackfrost.decode(data)) }
    }
}
