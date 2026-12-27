import Darwin
import Foundation

// Helpers both test targets use. Linked into NazarPlatformTests and
// NazarUITests only: no product depends on this target.

/// How busy the machine is now: 1 plus twice the load per core, at most 30.
/// A test whose steps must fit inside a short interval stretches the
/// interval by it; otherwise a stall fails the test with nothing wrong.
public func loadFactor() -> Double {
    var load = [0.0]
    guard getloadavg(&load, 1) == 1 else { return 30 }
    return min(30, 1 + 2 * load[0] / Double(ProcessInfo.processInfo.activeProcessorCount))
}

/// A fresh temporary folder, removed by the caller.
public func tempDir(_ prefix: String) throws -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("\(prefix)-\(UUID())")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
}

/// Polls cond until it holds, at most timeout, so a test does not depend
/// on thread start-up timing; whether it held in the end.
@discardableResult
public func waitUntil(timeout: TimeInterval = 5, interval: TimeInterval = 0.005, _ cond: () -> Bool) -> Bool {
    let end = Date().addingTimeInterval(timeout)
    while Date() < end {
        if cond() { return true }
        Thread.sleep(forTimeInterval: interval)
    }
    return cond()
}

/// A tool that did not exit 0, with what it printed.
public struct ToolFailure: Error, CustomStringConvertible {
    public let description: String
}

/// Runs a tool and requires exit 0; its stdout and stderr.
@discardableResult
public func tool(_ path: String, _ args: [String]) throws -> String {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    let out = Pipe()
    p.standardOutput = out
    p.standardError = out
    try p.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    let text = String(decoding: data, as: UTF8.self)
    guard p.terminationStatus == 0 else { throw ToolFailure(description: "\(path) \(args): \(text)") }
    return text
}

/// Signs the file at path ad hoc with /usr/bin/codesign (never a real
/// identity) and requires success.
public func adHocSign(_ path: String, identifier: String) throws {
    try tool("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", identifier, path])
}

/// `codesign -dvvv` of a file or a running PID: the values after `Key=` in
/// its report, the independent reading the signature tests compare with.
public func codesignReport(_ target: String) throws -> [String: String] {
    let text = try tool("/usr/bin/codesign", ["-dvvv", target])
    var out: [String: String] = [:]
    for line in text.split(separator: "\n") {
        guard let eq = line.firstIndex(of: "=") else { continue }
        let key = String(line[..<eq])
        let value = String(line[line.index(after: eq)...])
        if key == "Authority" { out[key, default: ""] += value + "\n" } else { out[key] = value }
    }
    return out
}

/// A value shared with other threads, read and changed under one lock:
/// what a test's callbacks collect.
public final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var v: T
    public init(_ v: T) { self.v = v }

    public var value: T {
        get { lock.withLock { v } }
        set { lock.withLock { v = newValue } }
    }

    /// Changes the value in one step (a read and a write of `value` are two).
    @discardableResult
    public func mutate<R>(_ f: (inout T) -> R) -> R { lock.withLock { f(&v) } }
}

extension Box where T == Int {
    /// Waits until the count is at least want, running this thread's run
    /// loop meanwhile (what is counted may be delivered on it); whether it is.
    public func wait(for want: Int, timeout: TimeInterval = 5) -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if value >= want { return true }
            RunLoop.current.run(until: Date().addingTimeInterval(0.01))
        }
        return value >= want
    }
}

extension Box where T: Collection {
    /// Waits until at least n elements came, then returns them all.
    public func wait(for n: Int, timeout: TimeInterval = 5) -> T {
        waitUntil(timeout: timeout) { value.count >= n }
        return value
    }
}
