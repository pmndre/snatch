import Foundation
import os.log

public enum BlocklistError: LocalizedError {
    case invalidURL(String)
    case subscriptionNotFound(String)
    case downloadFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let url):
            return "Invalid blocklist URL '\(url)' (must be a valid https:// URL)."
        case .subscriptionNotFound(let id):
            return "DNS blocklist subscription '\(id)' not found."
        case .downloadFailed(let reason):
            return reason
        }
    }
}

/// Bounded accumulator for streaming downloads: once `limit` bytes have been
/// accepted, further chunks are refused and buffered data is dropped, so a
/// hostile or broken list server cannot grow memory without bound before any
/// size check runs. Internal (not private) so tests can exercise the cap.
final class CappedDataCollector {
    let limit: Int
    private(set) var data = Data()
    private(set) var exceededLimit = false

    init(limit: Int) {
        self.limit = limit
    }

    /// Returns false once the cap is exceeded (caller should cancel the task).
    @discardableResult
    func append(_ chunk: Data) -> Bool {
        guard !exceededLimit else { return false }
        guard data.count + chunk.count <= limit else {
            exceededLimit = true
            data.removeAll()
            return false
        }
        data.append(chunk)
        return true
    }
}

/// URLSession delegate that streams a response body into a CappedDataCollector,
/// cancelling the task the moment the cap is exceeded.
final class BlocklistDownloadDelegate: NSObject, URLSessionDataDelegate {
    let semaphore = DispatchSemaphore(value: 0)
    let collector: CappedDataCollector
    private(set) var httpStatus: Int?
    private(set) var error: Error?

    init(collector: CappedDataCollector) {
        self.collector = collector
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        httpStatus = (response as? HTTPURLResponse)?.statusCode
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if !collector.append(data) {
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        self.error = error
        semaphore.signal()
    }
}

/// Manages open-source DNS blocklist subscriptions (HaGeZi, OISD, or custom URLs).
/// Caches normalized domain lists under ~/.config/snatch/blocklists/ and pushes a
/// compact merged newline-delimited UTF-8 payload to the System Extension over XPC.
final class BlocklistManager: ObservableObject {
    private let logger = Logger(subsystem: SharedConstants.appBundleID, category: "blocklists")
    private let ruleStore: RuleStore
    private let cacheDir: URL
    /// Downloads/refreshes. Concurrent so a long download (semaphore wait up to
    /// 50s per list) cannot head-of-line block rebuilds behind it.
    private let workQueue = DispatchQueue(label: "dev.drcmda.snatch.blocklists", qos: .utility, attributes: .concurrent)
    /// Serializes payload rebuilds (merge + push to extension) so concurrent
    /// rebuild requests cannot push out-of-order payloads.
    private let rebuildQueue = DispatchQueue(label: "dev.drcmda.snatch.blocklists.rebuild", qos: .utility)
    private let stateLock = NSLock()
    private var refreshTimer: Timer?

    private var cachedPayload = Data()
    private var cachedDomainCount = 0

    @Published var subscriptions: [DNSBlocklistSubscription] = []
    @Published var totalBlockedDomains: Int = 0
    @Published var isRefreshing: Bool = false
    @Published var lastError: String?

    var onMergedPayloadUpdated: ((Data, Int) -> Void)?

    private static let refreshIntervalSeconds: TimeInterval = 12 * 3600
    private static let maxDownloadBytes = 25 * 1024 * 1024

    init(ruleStore: RuleStore) {
        self.ruleStore = ruleStore
        self.cacheDir = ruleStore.configDirectory.appendingPathComponent("blocklists", isDirectory: true)
        try? FileManager.default.createDirectory(at: cacheDir, withIntermediateDirectories: true)

        let initialSubs = ruleStore.currentConfig().dns.subscriptions
        self.subscriptions = initialSubs

        // Load any previously cached lists immediately so protection is instant on launch.
        scheduleRebuild()
    }

    func startAutoRefresh() {
        // Refresh missing or stale (>12h) enabled lists shortly after startup
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            self?.refreshEnabled(force: false)
        }
        refreshTimer?.invalidate()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: Self.refreshIntervalSeconds, repeats: true) { [weak self] _ in
            self?.refreshEnabled(force: false)
        }
    }

    func currentPayload() -> Data {
        stateLock.lock()
        defer { stateLock.unlock() }
        return cachedPayload
    }

    func currentDomainCount() -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return cachedDomainCount
    }

    func currentSubscriptions() -> [DNSBlocklistSubscription] {
        ruleStore.currentConfig().dns.subscriptions
    }

    // MARK: - Subscription Mutations

    func setSubscriptionEnabled(id: String, enabled: Bool) throws -> [DNSBlocklistSubscription] {
        var found = false
        var needsDownload = false
        let updated = ruleStore.updateConfig { cfg in
            if let idx = cfg.dns.subscriptions.firstIndex(where: { $0.id == id }) {
                found = true
                cfg.dns.subscriptions[idx].enabled = enabled
                if enabled && !FileManager.default.fileExists(atPath: cacheFileURL(for: id).path) {
                    needsDownload = true
                }
            }
        }.dns.subscriptions

        guard found else {
            throw BlocklistError.subscriptionNotFound(id)
        }

        DispatchQueue.main.async {
            self.subscriptions = updated
        }

        if needsDownload {
            refreshEnabled(force: false)
        } else {
            scheduleRebuild()
        }
        return updated
    }

    func addSubscription(name: String, url: String, enabled: Bool = true) throws -> DNSBlocklistSubscription {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: trimmedURL),
              parsed.scheme?.lowercased() == "https",
              parsed.host != nil else {
            throw BlocklistError.invalidURL(url)
        }

        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = cleanName.isEmpty ? (parsed.host ?? "Custom List") : cleanName
        let slugBase = finalName.lowercased()
            .replacingOccurrences(of: "[^a-z0-9]+", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        let baseID = slugBase.isEmpty ? "custom-list" : String(slugBase.prefix(40))

        var created: DNSBlocklistSubscription?
        let updated = ruleStore.updateConfig { cfg in
            if let existingIdx = cfg.dns.subscriptions.firstIndex(where: { $0.url == trimmedURL }) {
                cfg.dns.subscriptions[existingIdx].name = finalName
                cfg.dns.subscriptions[existingIdx].enabled = enabled
                created = cfg.dns.subscriptions[existingIdx]
                return
            }
            var candidateID = baseID
            var suffix = 2
            while cfg.dns.subscriptions.contains(where: { $0.id == candidateID }) {
                candidateID = "\(baseID)-\(suffix)"
                suffix += 1
            }
            let sub = DNSBlocklistSubscription(id: candidateID, name: finalName, url: trimmedURL, enabled: enabled)
            cfg.dns.subscriptions.append(sub)
            created = sub
        }.dns.subscriptions

        DispatchQueue.main.async {
            self.subscriptions = updated
        }

        if enabled {
            refreshEnabled(force: false)
        }
        return created!
    }

    func removeSubscription(id: String) throws -> [DNSBlocklistSubscription] {
        var found = false
        let updated = ruleStore.updateConfig { cfg in
            let before = cfg.dns.subscriptions.count
            cfg.dns.subscriptions.removeAll { $0.id == id }
            found = cfg.dns.subscriptions.count < before
        }.dns.subscriptions

        guard found else {
            throw BlocklistError.subscriptionNotFound(id)
        }

        try? FileManager.default.removeItem(at: cacheFileURL(for: id))
        DispatchQueue.main.async {
            self.subscriptions = updated
        }
        scheduleRebuild()
        return updated
    }

    // MARK: - Downloading & Merging

    func refreshEnabled(force: Bool, completion: ((Int, String?) -> Void)? = nil) {
        workQueue.async { [weak self] in
            guard let self else { return }
            let subs = self.ruleStore.currentConfig().dns.subscriptions
            let now = Date()
            let targets = subs.filter { sub in
                guard sub.enabled else { return false }
                if force { return true }
                let cacheExists = FileManager.default.fileExists(atPath: self.cacheFileURL(for: sub.id).path)
                if !cacheExists { return true }
                guard let last = sub.lastUpdatedAt else { return true }
                return now.timeIntervalSince(last) >= Self.refreshIntervalSeconds
            }

            if targets.isEmpty {
                let count = self.rebuildMergedPayload()
                DispatchQueue.main.async {
                    completion?(count, nil)
                }
                return
            }

            DispatchQueue.main.async {
                self.isRefreshing = true
                self.lastError = nil
            }

            var firstError: String?
            for sub in targets {
                do {
                    let count = try self.downloadAndCache(subscription: sub)
                    self.updateSubscriptionMetadata(id: sub.id, domainCount: count, updatedAt: Date(), error: nil)
                } catch {
                    let msg = "\(sub.name): \(error.localizedDescription)"
                    self.logger.error("Blocklist download failed: \(msg, privacy: .public)")
                    self.updateSubscriptionMetadata(id: sub.id, domainCount: nil, updatedAt: nil, error: error.localizedDescription)
                    if firstError == nil { firstError = msg }
                }
            }

            let mergedCount = self.rebuildMergedPayload()
            let refreshedSubs = self.ruleStore.currentConfig().dns.subscriptions
            DispatchQueue.main.async {
                self.subscriptions = refreshedSubs
                self.isRefreshing = false
                self.lastError = firstError
                completion?(mergedCount, firstError)
            }
        }
    }

    private func downloadAndCache(subscription: DNSBlocklistSubscription) throws -> Int {
        guard let url = URL(string: subscription.url), url.scheme?.lowercased() == "https" else {
            throw BlocklistError.invalidURL(subscription.url)
        }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 20
        cfg.timeoutIntervalForResource = 45
        // Stream with a hard cap: the previous dataTask-then-check path buffered
        // the entire body in memory before the 25 MB limit was ever applied.
        let collector = CappedDataCollector(limit: Self.maxDownloadBytes)
        let delegate = BlocklistDownloadDelegate(collector: collector)
        let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        var request = URLRequest(url: url)
        request.setValue("Snatch/0.3 (+https://github.com/pmndre/snatch)", forHTTPHeaderField: "User-Agent")

        let task = session.dataTask(with: request)
        task.resume()

        if delegate.semaphore.wait(timeout: .now() + 50) == .timedOut {
            task.cancel()
            throw BlocklistError.downloadFailed("Download timed out")
        }
        if collector.exceededLimit {
            throw BlocklistError.downloadFailed("List exceeds 25 MB limit")
        }
        if let fetchErr = delegate.error {
            throw BlocklistError.downloadFailed(fetchErr.localizedDescription)
        }
        if let status = delegate.httpStatus, !(200...299).contains(status) {
            throw BlocklistError.downloadFailed("HTTP \(status)")
        }
        let data = collector.data
        guard !data.isEmpty else {
            throw BlocklistError.downloadFailed("Empty response")
        }
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
            throw BlocklistError.downloadFailed("Unreadable text encoding")
        }

        let domains = DomainBlocklistIndex.parseDomains(from: text)
        guard !domains.isEmpty else {
            throw BlocklistError.downloadFailed("Parsed 0 valid domains")
        }

        let normalizedText = domains.sorted().joined(separator: "\n") + "\n"
        try normalizedText.write(to: cacheFileURL(for: subscription.id), atomically: true, encoding: .utf8)
        logger.info("Cached blocklist '\(subscription.id, privacy: .public)' (\(domains.count) domains)")
        return domains.count
    }

    /// Synchronous rebuild on the serial rebuild queue (used by refreshEnabled,
    /// which needs the resulting count for its completion callback).
    @discardableResult
    private func rebuildMergedPayload() -> Int {
        rebuildQueue.sync { performRebuild() }
    }

    /// Fire-and-forget rebuild for external triggers; never queues behind a
    /// long download on workQueue.
    private func scheduleRebuild() {
        rebuildQueue.async { [weak self] in
            _ = self?.performRebuild()
        }
    }

    /// Must only run on rebuildQueue.
    private func performRebuild() -> Int {
        let subs = ruleStore.currentConfig().dns.subscriptions
        var merged = Set<String>()

        for sub in subs where sub.enabled {
            let fileURL = cacheFileURL(for: sub.id)
            guard let text = try? String(contentsOf: fileURL, encoding: .utf8) else { continue }
            text.enumerateLines { line, _ in
                if !line.isEmpty {
                    merged.insert(line)
                }
            }
        }

        let payloadData: Data
        if merged.isEmpty {
            payloadData = Data()
        } else {
            let joined = merged.joined(separator: "\n")
            payloadData = Data(joined.utf8)
        }

        stateLock.lock()
        cachedPayload = payloadData
        cachedDomainCount = merged.count
        stateLock.unlock()

        DispatchQueue.main.async {
            self.totalBlockedDomains = merged.count
        }
        onMergedPayloadUpdated?(payloadData, merged.count)
        return merged.count
    }

    private func updateSubscriptionMetadata(id: String, domainCount: Int?, updatedAt: Date?, error: String?) {
        _ = ruleStore.updateConfig { cfg in
            if let idx = cfg.dns.subscriptions.firstIndex(where: { $0.id == id }) {
                if let domainCount { cfg.dns.subscriptions[idx].domainCount = domainCount }
                if let updatedAt { cfg.dns.subscriptions[idx].lastUpdatedAt = updatedAt }
                cfg.dns.subscriptions[idx].lastError = error
            }
        }
    }

    private func cacheFileURL(for id: String) -> URL {
        let safe = id.replacingOccurrences(of: "[^a-zA-Z0-9._-]", with: "_", options: .regularExpression)
        return cacheDir.appendingPathComponent("\(safe).txt")
    }
}
