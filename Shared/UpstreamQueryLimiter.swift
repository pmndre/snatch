import Foundation

/// Thread-safe bound on concurrent upstream DNS queries.
///
/// Each in-flight query holds a transport task and (for DoT/plain) a live
/// NWConnection. Without the bound, a query flood from one looping app piles
/// those up without limit inside the system extension, where memory/file-
/// descriptor exhaustion is fatal to the whole firewall. Excess queries fail
/// fast (the DNS client retries), trading a dropped lookup under flood for a
/// live extension.
public final class UpstreamQueryLimiter {
    public let limit: Int
    private let lock = NSLock()
    private var inFlight = 0

    public init(limit: Int) {
        self.limit = max(1, limit)
    }

    /// Reserves a slot. Returns false when `limit` queries are already in flight.
    public func acquire() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard inFlight < limit else { return false }
        inFlight += 1
        return true
    }

    /// Releases a slot previously taken by `acquire()`. Over-release clamps at
    /// zero so a double-release can never inflate capacity beyond the limit.
    public func release() {
        lock.lock()
        defer { lock.unlock() }
        if inFlight > 0 { inFlight -= 1 }
    }
}
