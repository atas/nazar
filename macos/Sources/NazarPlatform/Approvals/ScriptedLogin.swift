import Foundation
import LocalAuthentication

/// A scripted login prompt for tests, the seamed conformance run and the
/// smoke host. Never used by nazar-agent. Answers queued with
/// `push` are used in order, then `defaultAnswer`.
public final class ScriptedLoginEvaluator: LoginEvaluator, @unchecked Sendable {
    private let lock = NSLock()
    private let answers: ScriptedAnswers
    private var _reasons: [String] = []
    private var active = 0
    private var _maxConcurrent = 0
    private var _delay: TimeInterval = 0

    public convenience init(defaultAnswer: Bool = false) { self.init(answers: ScriptedAnswers(defaultAnswer: defaultAnswer)) }

    /// Answers from a queue another scripted gate may share.
    public init(answers: ScriptedAnswers) { self.answers = answers }

    /// The answer when nothing is queued.
    public var defaultAnswer: Bool {
        get { answers.defaultAnswer }
        set { answers.defaultAnswer = newValue }
    }

    /// Every reason shown, in order.
    public var reasons: [String] { lock.withLock { _reasons } }

    /// The most evaluations ever in flight at once (1 when serialised).
    public var maxConcurrent: Int { lock.withLock { _maxConcurrent } }

    /// How long each evaluation takes (to observe serialisation).
    public var delay: TimeInterval {
        get { lock.withLock { _delay } }
        set { lock.withLock { _delay = newValue } }
    }

    public func push(_ allow: Bool) { answers.push(allow) }

    public func evaluate(reason: String, timeout: TimeInterval) throws -> AuthContext {
        let (allow, pause) = lock.withLock {
            active += 1
            _maxConcurrent = max(_maxConcurrent, active)
            _reasons.append(reason)
            return (answers.next(), _delay)
        }
        if pause > 0 { Thread.sleep(forTimeInterval: pause) }
        lock.withLock { active -= 1 }
        guard allow else { throw PlatformError.denied }
        return ScriptedAuthContext()
    }
}

/// The context a scripted approval holds (no LAContext).
public final class ScriptedAuthContext: AuthContext, @unchecked Sendable {
    private let lock = NSLock()
    private var _invalidated = false

    public init() {}

    public var invalidated: Bool { lock.withLock { _invalidated } }

    public var laContext: LAContext? { nil }

    public func invalidate() {
        lock.withLock { _invalidated = true }
    }
}
