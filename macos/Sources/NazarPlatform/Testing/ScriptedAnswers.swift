import Foundation

/// The answers a scripted gate gives: the pushed ones in order, then
/// `defaultAnswer` (deny unless said otherwise). For tests, the seamed
/// conformance run and the smoke host; never used by nazar-agent.
public final class ScriptedAnswers: @unchecked Sendable {
    private let lock = NSLock()
    private var queue: [Bool] = []
    private var fallback: Bool
    private var taken = 0

    public init(defaultAnswer: Bool = false) { fallback = defaultAnswer }

    /// The answer once the pushed ones are used up.
    public var defaultAnswer: Bool {
        get { lock.withLock { fallback } }
        set { lock.withLock { fallback = newValue } }
    }

    /// How many answers were asked for.
    public var asked: Int { lock.withLock { taken } }

    public func push(_ allow: Bool) {
        lock.withLock { queue.append(allow) }
    }

    public func next() -> Bool {
        lock.withLock {
            taken += 1
            return queue.isEmpty ? fallback : queue.removeFirst()
        }
    }
}
