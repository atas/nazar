import Foundation

/// One prompt on screen at a time: the callers of a gate take turns. A
/// caller's deadline counts from its call, so time spent waiting for
/// another prompt is used up.
final class PromptTurn: @unchecked Sendable {
    private let turn = DispatchSemaphore(value: 1)

    /// Runs body, with what is left of timeout, once it is this caller's
    /// turn; nil, without running it, when the time was used up waiting.
    func run<T>(timeout: TimeInterval, _ body: (TimeInterval) throws -> T) rethrows -> T? {
        let deadline = Date().addingTimeInterval(timeout)
        guard turn.wait(timeout: .now() + timeout) == .success else { return nil }
        defer { turn.signal() }
        let left = deadline.timeIntervalSinceNow
        guard left > 0 else { return nil }
        return try body(left)
    }
}
