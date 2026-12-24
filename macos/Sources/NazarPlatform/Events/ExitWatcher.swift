import Dispatch
import Foundation

/// Platform.OnProcessExit (spec 4.3: session approvals end when the session
/// root exits): a kqueue NOTE_EXIT source per watch. fired runs exactly
/// once, on a background queue: after the process named by the full ref
/// exits, or promptly when that process is already gone (a zombie counts
/// as gone), never existed, or the ref is not a full ref (pid <= 0 or
/// generation 0, which can never name one process instance).
///
/// The source is registered before the generation check: if the check
/// still sees the ref's instance, the source was attached to that instance,
/// so an exit between the two is caught either by the event or by the
/// check, and fired runs a single time whichever is first: only the one
/// that takes the watch out of `sources` runs it. The
/// check also covers the kqueue refusing to attach for a reason other than
/// ESRCH (libdispatch turns ESRCH into a synthetic NOTE_EXIT).
public final class ExitWatcher: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.nazar.exit-watcher")
    private let lock = NSLock()
    private var sources: [UInt64: (source: DispatchSourceProcess, fired: @Sendable () -> Void)] = [:]
    private var nextID: UInt64 = 1

    public init() {}

    deinit {
        let all = lock.withLock {
            defer { sources.removeAll() }
            return Array(sources.values)
        }
        for entry in all { entry.source.cancel() }
    }

    /// Returns at once; fired runs exactly once, on a background queue,
    /// never with the watcher's lock held (it may call back into the watcher).
    public func watch(_ ref: ProcessRef, _ fired: @escaping @Sendable () -> Void) {
        // Not a full ref: never a kqueue watch on pid 0, -1 or a PID-only
        // ref (it names no single instance), so fire promptly.
        guard ref.pid > 0, ref.generation != 0 else {
            queue.async(execute: fired)
            return
        }
        // Register first, then check (see the type comment).
        let src = DispatchSource.makeProcessSource(identifier: ref.pid, eventMask: .exit, queue: queue)
        let id = lock.withLock {
            let id = nextID
            nextID += 1
            sources[id] = (src, fired)
            return id
        }
        src.setEventHandler { [weak self] in self?.finish(id) }
        src.resume()
        if KernelProc.live(ref) == nil {
            queue.async { [weak self] in self?.finish(id) }
        }
    }

    /// Watches still waiting for an exit (tests).
    public var pending: Int {
        lock.withLock { sources.count }
    }

    /// Whoever takes the entry out of the map runs fired; a second call
    /// finds nothing.
    private func finish(_ id: UInt64) {
        guard let (src, fired) = lock.withLock({ sources.removeValue(forKey: id) }) else { return }
        src.cancel()
        fired()
    }
}
