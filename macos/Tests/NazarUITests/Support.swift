import Foundation
import Security
import Testing
@testable import NazarUI
@_exported import NazarTestSupport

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

    /// The text of one file of Views.
    static func view(_ name: String) throws -> String { try text(views.appendingPathComponent(name)) }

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

/// The same, once the model has read the recorded `<noun> list`.
@MainActor
func loaded<M: RuleEditing>(_ model: @MainActor (CLIClient, ChangeRunner) -> M, _ noun: String) async throws -> (FakeCLIRunner, M) {
    let (r, m) = world(model)
    r.on([noun, "list"], try Fixture.result(noun + "-list", exit: 0))
    await m.refresh()
    return (r, m)
}

/// A page's recent activity is its own audit lines (`nazar log --since 24h
/// --target T`), newest first, shown only under the name they were read
/// for: one read of fixture for name runs exactly that command, and its
/// events are target's, with these decisions in order.
@MainActor
func expectOwnLog<M: TargetLogging>(_ r: FakeCLIRunner, _ m: M, name: String, target: String, fixture: String,
                                    decisions: [String], sourceLocation: SourceLocation = #_sourceLocation) async throws {
    r.on(["log"], try Fixture.result(fixture, exit: 0))
    #expect(m.activity(for: name) == nil, sourceLocation: sourceLocation)
    await m.loadActivity(name)
    #expect(r.calls == [["--json", "log", "--since", "24h", "--target", target]], sourceLocation: sourceLocation)
    let events = try #require(m.activity(for: name), sourceLocation: sourceLocation)
    #expect(events.allSatisfy { $0.fields["target"] == target }, sourceLocation: sourceLocation)
    #expect(events.map { $0.fields["decision"] } == decisions, sourceLocation: sourceLocation)
    #expect(m.activityLog.error == nil, sourceLocation: sourceLocation)
}

/// A read that started earlier and ends later never replaces a later one:
/// the slow read of slow can't put its lines under latest, read after it.
@MainActor
func expectTheLatestReadWins<M: TargetLogging>(_ r: FakeCLIRunner, _ m: M, slow: String, latest: String,
                                               sourceLocation: SourceLocation = #_sourceLocation) async {
    let before = r.calls.count
    r.callDelay = .milliseconds(200)
    let read = Task { await m.loadActivity(slow) }
    #expect(await eventually { r.calls.count == before + 1 }, sourceLocation: sourceLocation)
    r.callDelay = .zero
    await m.loadActivity(latest)
    await read.value
    #expect(m.activity(for: latest) != nil && m.activity(for: slow) == nil, sourceLocation: sourceLocation)
}

/// A log that can't be read shows why and keeps no lines; nothing else is
/// run for it.
@MainActor
func expectUnreadableLogShowsWhy<M: TargetLogging>(_ r: FakeCLIRunner, _ m: M, name: String, target: String,
                                                   sourceLocation: SourceLocation = #_sourceLocation) async throws {
    r.on(["log"], try Fixture.result("unavailable", exit: 5))
    await m.loadActivity(name)
    #expect(m.activity(for: name) == nil && (m.activityLog.error ?? "").contains("isn't running"), sourceLocation: sourceLocation)
    #expect(r.calls == [["--json", "log", "--since", "24h", "--target", target]], sourceLocation: sourceLocation)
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

/// Runs body with a temporary folder, removed afterwards.
func withTempDir(_ body: (_ dir: URL) throws -> Void) throws {
    let dir = try tempDir("nzui-sig")
    defer { try? FileManager.default.removeItem(at: dir) }
    try body(dir)
}

/// The same for a body that waits.
func withTempDir(_ body: (_ dir: URL) async throws -> Void) async throws {
    let dir = try tempDir("nzui-sig")
    defer { try? FileManager.default.removeItem(at: dir) }
    try await body(dir)
}

/// Writes data as the LaunchAgent plist dev.nazar.agent of home.
func writeAgentPlist(_ home: URL, _ data: Data) throws {
    let agents = home.appendingPathComponent("Library/LaunchAgents")
    try FileManager.default.createDirectory(at: agents, withIntermediateDirectories: true)
    try data.write(to: agents.appendingPathComponent("dev.nazar.agent.plist"))
}

/// `system` (a path under /bin or /usr/bin) copied to `to`, thinned to its
/// arm64e slice (a cdhash names one architecture; the real CLI is arm64
/// only) and signed ad hoc as `identifier` (the CLI's, unless given).
@discardableResult
func signedCopy(of system: String, to: URL, identifier: String = "dev.nazar.cli") throws -> URL {
    try FileManager.default.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? FileManager.default.removeItem(at: to)
    try tool("/usr/bin/lipo", [system, "-thin", "arm64e", "-output", to.path])
    try adHocSign(to.path, identifier: identifier)
    return to
}

/// Writes body as an executable file at url (its folder is made, a file
/// there is replaced): a script standing in for a program.
func writeScript(_ body: String, to url: URL) throws {
    try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? FileManager.default.removeItem(at: url)
    try Data(body.utf8).write(to: url)
    chmod(url.path, 0o755)
}

/// Runs body with a temporary folder and, in it, `nazar`: a copy of system
/// signed ad hoc as dev.nazar.cli. The folder is removed afterwards.
func withSignedCLI(of system: String, _ body: (_ dir: URL, _ cli: URL) async throws -> Void) async throws {
    try await withTempDir { dir in
        try await body(dir, try signedCopy(of: system, to: dir.appendingPathComponent("nazar")))
    }
}

/// The runner refused the program at the CLI's path and it never ran,
/// through run() and through stream(): run() exits 126 with nothing on
/// stdout and `says` on stderr, the stream prints no line and exits 126,
/// and after each the program has not made marker (the file it would
/// make). between runs after run() and before the stream.
func expectRefusedUnrun(_ runner: CLIRunner, _ args: [String], marker: URL?,
                        says: String = "not the nazar CLI this app trusts", note: String = "",
                        between: () -> Void = {}, sourceLocation: SourceLocation = #_sourceLocation) async {
    func unrun(_ how: String) {
        guard let marker else { return }
        #expect(!FileManager.default.fileExists(atPath: marker.path), "the refused program ran (\(how)) \(note)",
                sourceLocation: sourceLocation)
    }
    let r = await runner.run(args)
    #expect(r.exitCode == ProcessCLIRunner.refusedSignature && r.stdout.isEmpty && r.stderr.contains(says), "\(note) \(r)",
            sourceLocation: sourceLocation)
    unrun("run")
    between()
    let got = await runner.collect(args)
    #expect(got.lines.isEmpty && got.exit == ProcessCLIRunner.refusedSignature, "\(note) \(got.lines), exit \(got.exit)",
            sourceLocation: sourceLocation)
    unrun("stream")
}

/// The runner of cli under req whose check of the running process first
/// waits 200 ms (an early writer would have drained input by then) and
/// notes whether input is still "whole" or "wiped", then makes the real
/// check; and those notes.
func inputWatchingRunner(_ cli: URL, _ req: CLIRequirement, _ input: CLIInput) -> (ProcessCLIRunner, LinesBox) {
    let atCheck = LinesBox()
    let runner = ProcessCLIRunner(cli: cli, requirement: req, checkRunning: { pid, r in
        Thread.sleep(forTimeInterval: 0.2)
        atCheck.add(input.isWiped ? "wiped" : "whole")
        return CodeSignature.checkRunning(pid: pid, r)
    })
    return (runner, atCheck)
}

/// What a stream printed and how it ended.
final class LinesBox: @unchecked Sendable {
    private let all = Box<[String]>([])
    var exit: Int32 = -1
    var stream: CLIStream?
    func add(_ s: String) { all.mutate { $0.append(s) } }
    var lines: [String] { all.value }
}

extension CLIRunner {
    /// Streams args until the CLI exits: its lines and its exit code. With
    /// stopAfterFirstLine the stream is stopped as soon as it prints a line.
    func collect(_ args: [String], stopAfterFirstLine: Bool = false) async -> LinesBox {
        let got = LinesBox()
        await withCheckedContinuation { (k: CheckedContinuation<Void, Never>) in
            got.stream = stream(args, onLine: { l in
                got.add(String(decoding: l, as: UTF8.self))
                if stopAfterFirstLine { got.stream?.stop() }
            }, onExit: { code in got.exit = code; k.resume() })
        }
        return got
    }
}

extension CodeSignature {
    /// The cdhash (lowercase hex) of the code at url, or nil when it has no
    /// valid signature. What `make ui` pins, computed the same way.
    static func cdhash(of url: URL) -> String? {
        var sc: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &sc) == errSecSuccess, let sc,
              SecStaticCodeCheckValidity(sc, [], nil) == errSecSuccess,
              case .success(let i) = info(sc), let h = i[kSecCodeInfoUnique as String] as? Data else { return nil }
        return h.map { String(format: "%02x", $0) }.joined()
    }
}
