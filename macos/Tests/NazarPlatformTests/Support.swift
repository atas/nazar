import AppKit
import Darwin
import Foundation
import Testing
@testable import NazarPlatform
@_exported import NazarTestSupport

// Helpers more than one suite of NazarPlatformTests uses; loadFactor,
// tempDir, waitUntil, tool and adHocSign are NazarTestSupport's.

/// A /bin/sleep started with posix_spawn, so Foundation never reaps it:
/// after SIGKILL it stays a zombie (exited, still in the process table)
/// until reap(). Always reaped at the end of the test.
final class RawChild {
    let pid: pid_t
    private var reaped = false

    /// zombie: killed at once and returned only when the kernel reports it
    /// as a zombie.
    init(seconds: Int = 60, zombie: Bool = false) throws {
        var pid: pid_t = 0
        let argv: [UnsafeMutablePointer<CChar>?] = [strdup("/bin/sleep"), strdup(String(seconds)), nil]
        defer { argv.forEach { free($0) } }
        let rc = posix_spawn(&pid, "/bin/sleep", nil, nil, argv, environ)
        guard rc == 0 else { throw POSIXError(POSIXErrorCode(rawValue: rc) ?? .EIO) }
        self.pid = pid
        if zombie {
            killKeepingZombie()
            try #require(waitUntilZombie(), "the killed child did not become a zombie")
        }
    }

    /// Kills the child without reaping it.
    func killKeepingZombie() { _ = Darwin.kill(pid, SIGKILL) }

    /// Waits until the kernel reports the child as a zombie.
    func waitUntilZombie(timeout: TimeInterval = 5) -> Bool {
        waitUntil(timeout: timeout, interval: 0.01) { KernelProc.info(pid)?.zombie == true }
    }

    /// Reaps the child, once: what waitpid answered (the PID), or 0 when
    /// it was reaped before.
    @discardableResult
    func reap() -> pid_t {
        guard !reaped else { return 0 }
        reaped = true
        _ = Darwin.kill(pid, SIGKILL)
        var status: Int32 = 0
        return waitpid(pid, &status, 0)
    }

    deinit { reap() }
}

extension Confirmer {
    /// Whether the dialog allowed: the tests' short form of answer.
    func confirm(_ prompt: PromptSpec) throws -> Bool { try answer(prompt) == .allowed }
}

extension KernelProc {
    /// The arguments (KERN_PROCARGS2 through ProcArgs), or [] when
    /// unreadable (another user's process) or absent.
    static func args(_ pid: Int32) -> [String] {
        procArgs(pid).flatMap { ProcArgs.parse($0)?.args } ?? []
    }
}

/// Collects every NSTextField's text and every NSButton's title under a
/// view. This reads the view objects directly, not the Accessibility tree.
enum ViewText {
    /// Every view of one type at or under v, in the order they are laid out.
    static func all<V: NSView>(_ type: V.Type, under v: NSView) -> [V] {
        ((v as? V).map { [$0] } ?? []) + v.subviews.flatMap { all(type, under: $0) }
    }

    static func labels(_ v: NSView) -> [String] { all(NSTextField.self, under: v).map(\.stringValue) }

    static func buttons(_ v: NSView) -> [String] { all(NSButton.self, under: v).map(\.title) }
}
