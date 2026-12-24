import Foundation
import Testing
@testable import NazarUI

/// The fixtures: the real CLI's --json output (cmd/nazar TestUIFixtures).
enum Fixture {
    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")

    static func data(_ name: String) throws -> Data {
        try Data(contentsOf: dir.appendingPathComponent(name))
    }

    /// The stdout of one recorded command (name without .jsonl).
    static func stdout(_ name: String) throws -> Data { try data(name + ".jsonl") }

    static func result(_ name: String, exit: Int32) throws -> CLIResult {
        CLIResult(exitCode: exit, stdout: try stdout(name))
    }

    /// The lines of one recorded command, as a stream delivers them.
    static func lines(_ name: String) throws -> [Data] {
        try stdout(name).split(separator: 0x0A).map { Data($0) }
    }

    /// The first object of kind a recorded command (exit 0) printed, decoded.
    static func first<T: Decodable>(_ name: String, kind: String, as t: T.Type,
                                    sourceLocation: SourceLocation = #_sourceLocation) throws -> T {
        try #require(CLIClient.outcome(try result(name, exit: 0)).first(kind, as: t), sourceLocation: sourceLocation)
    }

    /// A run that printed one Problem (code "error") and exited with exit.
    static func problem(exit: Int32, message: String) -> CLIResult {
        CLIResult(exitCode: exit, stdout: Data("{\"apiVersion\":\"nazar/v1\",\"kind\":\"Problem\",\"code\":\"error\",\"message\":\"\(message)\"}\n".utf8))
    }
}

/// NazarUI's sources, for the tests that pin what they may say.
enum UISources {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../Sources/NazarUI").standardizedFileURL
    static let views = root.appendingPathComponent("Views")

    /// Every Swift file under root, Views included.
    static func files() throws -> [URL] {
        try #require(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil)?
            .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" })
    }

    static func text(_ file: URL) throws -> String { try String(contentsOf: file, encoding: .utf8) }

    /// A file's lines, trimmed, without the lines that are only a comment.
    static func code(_ file: URL) throws -> [String] {
        try text(file).split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.hasPrefix("//") }
    }
}

/// A FakeCLIRunner with the client and the change runner over it.
@MainActor
func world() -> (FakeCLIRunner, CLIClient, ChangeRunner) {
    let r = FakeCLIRunner()
    let c = CLIClient(runner: r)
    return (r, c, ChangeRunner(client: c))
}

/// The same, with the one model a suite is about.
@MainActor
func world<M>(_ model: @MainActor (CLIClient, ChangeRunner) -> M) -> (FakeCLIRunner, M) {
    let (r, c, ch) = world()
    return (r, model(c, ch))
}

/// A CLIRunner that answers from scripted results and records every argv.
/// Nothing is run.
final class FakeCLIRunner: CLIRunner, @unchecked Sendable {
    private let lock = NSLock()
    private var answers: [(match: [String], result: CLIResult)] = []
    private var _calls: [[String]] = []
    private var _inputs: [Data?] = []
    /// Lines each stream started with these leading arguments prints.
    var streamLines: [String: [Data]] = [:]
    var streamExit: Int32 = 0
    /// When set, a stream ends only after stop(), a little later, with 143
    /// (128 + SIGTERM), as the real runner's child does.
    var exitOnStop = false
    /// How long run() takes after it recorded the call (a CLI call is not
    /// instant; `calls` shows one in flight).
    var callDelay: Duration = .zero
    private(set) var stopped = 0

    var calls: [[String]] { lock.lock(); defer { lock.unlock() }; return _calls }
    /// The input of every run, in the order of calls' runs (nil: none). Tests only.
    var inputs: [Data?] { lock.lock(); defer { lock.unlock() }; return _inputs }

    /// Answers argv that starts with ["--json"] + prefix with result
    /// (the first match wins; answers are reused).
    func on(_ prefix: [String], _ result: CLIResult) {
        lock.lock()
        answers.append((["--json"] + prefix, result))
        lock.unlock()
    }

    func run(_ args: [String], input: CLIInput?) async -> CLIResult {
        let given = input?.drain { Data($0) }
        let delay: Duration = lock.withLock { _calls.append(args); _inputs.append(given); return callDelay }
        try? await Task.sleep(for: delay)
        return lock.withLock {
            for a in answers where args.starts(with: a.match) { return a.result }
            return CLIResult(exitCode: 1, stderr: "FakeCLIRunner: no answer for \(args)")
        }
    }

    func stream(_ args: [String], onLine: @escaping @Sendable (Data) -> Void,
                onExit: @escaping @Sendable (Int32) -> Void) -> CLIStream {
        lock.lock()
        _calls.append(args)
        let lines = streamLines[args.dropFirst().joined(separator: " ")] ?? []
        let code = streamExit
        let late = exitOnStop
        lock.unlock()
        var onStop: (@Sendable () -> Void)?
        if late {
            onStop = { DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) { onExit(143) } }
        }
        let s = FakeStream(self, onStop: onStop)
        DispatchQueue.global().async {
            for l in lines { onLine(l) }
            if !late { onExit(code) }
        }
        return s
    }

    fileprivate func noteStop() { lock.lock(); stopped += 1; lock.unlock() }
}

final class FakeStream: CLIStream, @unchecked Sendable {
    let runner: FakeCLIRunner
    private let lock = NSLock()
    private var onStop: (@Sendable () -> Void)?
    init(_ r: FakeCLIRunner, onStop: (@Sendable () -> Void)? = nil) {
        runner = r
        self.onStop = onStop
    }
    func stop() {
        runner.noteStop()
        let end: (@Sendable () -> Void)? = lock.withLock { defer { onStop = nil }; return onStop }
        end?()
    }
}

/// How busy the machine is now: 1 plus twice the load per core, at most 30
/// (as in NazarPlatformTests). A test whose steps must fit inside a short
/// interval stretches the interval by it, so a stall doesn't fail it.
func loadFactor() -> Double {
    var load = [0.0]
    guard getloadavg(&load, 1) == 1 else { return 30 }
    return min(30, 1 + 2 * load[0] / Double(ProcessInfo.processInfo.activeProcessorCount))
}

/// Waits (letting the main queue run) until cond holds, at most 30 s: it
/// stops as soon as it does, so the limit only costs time on a failure.
@MainActor
func eventually(_ cond: @MainActor () -> Bool) async -> Bool {
    let end = Date().addingTimeInterval(30)
    while Date() < end {
        if cond() { return true }
        try? await Task.sleep(nanoseconds: 10_000_000)
    }
    return cond()
}
