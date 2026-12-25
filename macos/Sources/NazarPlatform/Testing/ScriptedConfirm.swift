import Foundation

/// A scripted `dialog` gate for tests, the seamed conformance run and the
/// smoke host. Never used by nazar-agent.
public final class ScriptedConfirmer: Confirmer, @unchecked Sendable {
    private let lock = NSLock()
    private let answers: ScriptedAnswers
    private var _prompts: [PromptSpec] = []

    public convenience init(defaultAnswer: Bool = false) { self.init(answers: ScriptedAnswers(defaultAnswer: defaultAnswer)) }

    /// Answers from a queue another scripted gate may share.
    public init(answers: ScriptedAnswers) { self.answers = answers }

    /// The answer once the pushed ones are used up.
    public var defaultAnswer: Bool {
        get { answers.defaultAnswer }
        set { answers.defaultAnswer = newValue }
    }

    /// Every prompt it was asked, in order.
    public var prompts: [PromptSpec] { lock.withLock { _prompts } }

    public func push(_ allow: Bool) { answers.push(allow) }

    public func answer(_ prompt: PromptSpec) throws -> ConfirmOutcome {
        lock.withLock {
            _prompts.append(prompt)
            return answers.next() ? .allowed : .denied
        }
    }
}
