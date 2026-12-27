import AppKit
import CryptoKit
import Darwin
import Foundation
import Testing
@testable import NazarPlatform
@_exported import NazarTestSupport

// Helpers more than one suite of NazarPlatformTests uses; loadFactor,
// tempDir, waitUntil, tool, adHocSign and codesignReport are NazarTestSupport's.

/// Copies the system tool at `system` (/usr/bin/true unless given) to
/// `dir/name` and signs the copy ad hoc with `identifier` (never a real
/// identity): two copies signed alike are one signature (ad-hoc signing is
/// deterministic), at two paths. A copy of an Apple platform binary that
/// keeps Apple's signature is killed by the system when run.
func adHocTool(_ dir: URL, _ name: String, of system: String = "/usr/bin/true", identifier: String) throws -> URL {
    let tool = dir.appendingPathComponent(name)
    try FileManager.default.createDirectory(at: tool.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? FileManager.default.removeItem(at: tool)
    try FileManager.default.copyItem(at: URL(fileURLWithPath: system), to: tool)
    try adHocSign(tool.path, identifier: identifier)
    return tool
}

/// Whether der is a valid ECDSA signature of msg under the X9.63 public
/// key pub.
func verifies(_ pub: Data, _ der: Data, _ msg: Data) throws -> Bool {
    try P256.Signing.PublicKey(x963Representation: pub)
        .isValidSignature(P256.Signing.ECDSASignature(derRepresentation: der), for: msg)
}

/// The ECDH shared secret of local with the X9.63 public key pub, in
/// software.
func sharedSecret(_ local: P256.KeyAgreement.PrivateKey, _ pub: Data) throws -> Data {
    try local.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: pub)).withUnsafeBytes { Data($0) }
}

/// Starts a program (/bin/sleep 60 unless given) with an open pipe on its
/// stdin and no output, and kills it at the end of the test. configure
/// sets what else the test needs before it starts.
final class Sleeper {
    let process = Process()
    init(_ executable: URL = URL(fileURLWithPath: "/bin/sleep"), arguments: [String] = ["60"],
         configure: (Process) -> Void = { _ in }) throws {
        process.executableURL = executable
        process.arguments = arguments
        process.standardInput = Pipe()
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        configure(process)
        try process.run()
    }
    var pid: Int32 { process.processIdentifier }
    func kill() {
        if process.isRunning { process.terminate() }
        process.waitUntilExit()
    }
    deinit { kill() }
}

/// A child started with posix_spawn in "/", with exactly argv and env and
/// a pipe on its stdin: next() writes one line, which makes the probe (or
/// bash's `read _ && exec "$@"`) exec. Foundation never reaps it: once
/// killed it stays a zombie (exited, still in the process table) until
/// reap(). Always reaped at the end of the test.
final class ExecChild {
    let pid: pid_t
    let ref: ProcessRef
    private let input: Int32
    private var reaped = false

    /// path is what posix_spawn runs (argv[0] when nil). zombie: killed at
    /// once and returned only when the kernel reports it as a zombie.
    init(_ argv: [String] = ["/bin/sleep", "60"], env: [String] = [], path: String? = nil, zombie: Bool = false) throws {
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { throw POSIXError(.EIO) }
        var fa: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fa)
        defer { posix_spawn_file_actions_destroy(&fa) }
        posix_spawn_file_actions_adddup2(&fa, fds[0], 0)
        posix_spawn_file_actions_addclose(&fa, fds[0])
        posix_spawn_file_actions_addclose(&fa, fds[1])
        posix_spawn_file_actions_addchdir_np(&fa, "/")
        let cargv = argv.map { strdup($0) } + [nil], cenv = env.map { strdup($0) } + [nil]
        defer { (cargv + cenv).forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path ?? argv[0], &fa, nil, cargv, cenv)
        close(fds[0])
        guard rc == 0, let k = KernelProc.info(pid) else {
            close(fds[1])
            throw POSIXError(POSIXErrorCode(rawValue: rc) ?? .EIO)
        }
        self.pid = pid
        ref = ProcessRef(pid: pid, generation: k.generation)
        input = fds[1]
        if zombie {
            killKeepingZombie()
            try #require(waitUntilZombie(), "the killed child did not become a zombie")
        }
    }

    func next() { _ = write(input, "\n", 1) }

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

    deinit {
        reap()
        close(input)
    }
}

/// Posts the distributed notification `name`, as the system posts its
/// screen-lock one. Tests never post the system's own.
func post(_ name: String) {
    precondition(name != ScreenLockWatcher.systemName, "tests never post the system's screen-lock notification")
    DistributedNotificationCenter.default().postNotificationName(Notification.Name(name), object: nil, userInfo: nil,
                                                                deliverImmediately: true)
}

/// The full ref of the live process pid.
func liveRef(_ pid: Int32) throws -> ProcessRef {
    ProcessRef(pid: pid, generation: try #require(KernelProc.info(pid)).generation)
}

/// The four bytes a KERN_PROCARGS2 buffer starts with: argc, little-endian.
func argcHeader(_ n: Int32) -> [UInt8] { withUnsafeBytes(of: n.littleEndian) { Array($0) } }

/// A KERN_PROCARGS2 buffer: argc, then parts (the exec path first), each
/// with its NUL; the last one without it when trailingNUL is false.
func procargs(argc: Int32, _ parts: [String], trailingNUL: Bool = true) -> [UInt8] {
    var b = argcHeader(argc)
    for (i, p) in parts.enumerated() {
        b += Array(p.utf8)
        if trailingNUL || i < parts.count - 1 { b.append(0) }
    }
    return b
}

/// A KERN_PROCARGS2 buffer with the exec path padded to 8 bytes as the
/// kernel does, then strings (argv, then the environment) and tail.
func paddedProcargs(argc: Int32, path: String, strings: [String], tail: [UInt8] = [0, 0]) -> [UInt8] {
    var b = argcHeader(argc) + Array(path.utf8) + [0]
    while (b.count - 4) % 8 != 0 { b.append(0) }
    for s in strings { b += Array(s.utf8) + [0] }
    return b + tail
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
