import Foundation

/// A child started with posix_spawn: stdin is /dev/null (or, with input, a
/// pipe whose write end only the app holds), stdout and stderr are pipes,
/// no other descriptor of the app is inherited
/// (POSIX_SPAWN_CLOEXEC_DEFAULT), and every signal is at its default,
/// unblocked (POSIX_SPAWN_SETSIGDEF, POSIX_SPAWN_SETSIGMASK). Started suspended
/// (POSIX_SPAWN_START_SUSPENDED) it has not run an instruction until
/// resume(). The pid is never signalled once the child is reaped: waitExit
/// waits without reaping (waitid WNOWAIT), marks it exited under the lock,
/// and only then reaps it, so a pid the system gave to another process is
/// never signalled.
final class SpawnedChild: @unchecked Sendable {
    let pid: pid_t
    let stdout: FileHandle
    let stderr: FileHandle
    private let lock = NSLock()
    private var exited = false
    private var status: Int32 = 0
    /// The write end of the child's stdin pipe; -1 without input or once closed.
    private var inputFD: Int32

    private init(pid: pid_t, stdout: FileHandle, stderr: FileHandle, inputFD: Int32) {
        self.pid = pid
        self.stdout = stdout
        self.stderr = stderr
        self.inputFD = inputFD
    }

    struct SpawnError: Error, CustomStringConvertible {
        let errno: Int32
        var description: String { String(cString: strerror(errno)) }
    }

    /// With input, stdin is a pipe: both ends close-on-exec at once (no
    /// other child of the app gets one), the write end never raises SIGPIPE
    /// (a CLI that exits unread gives EPIPE), and the read end is closed here
    /// after the spawn, so the CLI's exit ends any write.
    static func spawn(_ path: String, args: [String], environment: [String: String], suspended: Bool, input: Bool = false) throws -> SpawnedChild {
        let pipes = try makePipes(input: input)
        var fa = fileActions(pipes)
        defer { posix_spawn_file_actions_destroy(&fa) }
        var attr = attributes(suspended: suspended)
        defer { posix_spawnattr_destroy(&attr) }
        let argv = ([path] + args).map { strdup($0) } + [nil]
        let envp = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer {
            argv.forEach { free($0) }
            envp.forEach { free($0) }
        }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, path, &fa, &attr, argv, envp)
        // The child's ends are the child's alone now.
        close(pipes.out.write)
        close(pipes.err.write)
        if let i = pipes.input { close(i.read) }
        guard rc == 0 else {
            close(pipes.out.read); close(pipes.err.read)
            if let i = pipes.input { close(i.write) }
            throw SpawnError(errno: rc)
        }
        return SpawnedChild(pid: pid, stdout: FileHandle(fileDescriptor: pipes.out.read, closeOnDealloc: true),
                            stderr: FileHandle(fileDescriptor: pipes.err.read, closeOnDealloc: true),
                            inputFD: pipes.input?.write ?? -1)
    }

    /// One pipe; a failure to open it leaves no descriptor behind.
    private struct PipePair {
        let read: Int32
        let write: Int32

        init() throws {
            var fds: [Int32] = [-1, -1]
            guard pipe(&fds) == 0 else { throw SpawnError(errno: errno) }
            (read, write) = (fds[0], fds[1])
        }

        func closeBoth() {
            close(read)
            close(write)
        }
    }

    /// The pipes of one spawn: stdout, stderr and, with input, stdin.
    private struct Pipes {
        let out: PipePair
        let err: PipePair
        let input: PipePair?
    }

    /// Opens the pipes; when one can't be made ready, every end opened so
    /// far is closed.
    private static func makePipes(input: Bool) throws -> Pipes {
        var opened: [PipePair] = []
        do {
            let out = try PipePair()
            opened.append(out)
            let err = try PipePair()
            opened.append(err)
            guard input else { return Pipes(out: out, err: err, input: nil) }
            let inp = try PipePair()
            opened.append(inp)
            _ = fcntl(inp.read, F_SETFD, FD_CLOEXEC)
            _ = fcntl(inp.write, F_SETFD, FD_CLOEXEC)
            guard fcntl(inp.write, F_SETNOSIGPIPE, 1) == 0 else { throw SpawnError(errno: errno) }
            return Pipes(out: out, err: err, input: inp)
        } catch {
            opened.forEach { $0.closeBoth() }
            throw error
        }
    }

    /// The child's descriptors 0, 1 and 2: stdin is the input pipe or
    /// /dev/null. The caller destroys the actions.
    private static func fileActions(_ pipes: Pipes) -> posix_spawn_file_actions_t? {
        var fa: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&fa)
        if let i = pipes.input {
            posix_spawn_file_actions_adddup2(&fa, i.read, 0)
        } else {
            posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0)
        }
        posix_spawn_file_actions_adddup2(&fa, pipes.out.write, 1)
        posix_spawn_file_actions_adddup2(&fa, pipes.err.write, 2)
        return fa
    }

    /// The spawn's attributes; the caller destroys them.
    private static func attributes(suspended: Bool) -> posix_spawnattr_t? {
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        // Every signal at its default and none blocked: the child must not
        // inherit an ignored SIGTERM (stop() relies on it) or a mask.
        var none = sigset_t(), all = sigset_t()
        sigemptyset(&none)
        sigfillset(&all)
        posix_spawnattr_setsigmask(&attr, &none)
        posix_spawnattr_setsigdefault(&attr, &all)
        var flags = Int32(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
        if suspended { flags |= Int32(POSIX_SPAWN_START_SUSPENDED) }
        posix_spawnattr_setflags(&attr, Int16(flags))
        return attr
    }

    /// Writes input to the child's stdin straight from its buffer, then
    /// closes stdin; the input is wiped either way. A write error other than
    /// EINTR (EPIPE: the CLI exited without reading) ends the write.
    func writeInput(_ input: CLIInput) {
        let fd = lock.withLock { inputFD }
        guard fd >= 0 else {
            input.wipe()
            return
        }
        input.drain { buf in
            guard let base = buf.baseAddress else { return }
            var done = 0
            while done < buf.count {
                let n = Darwin.write(fd, base + done, buf.count - done)
                if n > 0 {
                    done += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }
        closeInput()
    }

    /// Closes the write end of the child's stdin, once.
    func closeInput() {
        lock.withLock {
            if inputFD >= 0 {
                close(inputFD)
                inputFD = -1
            }
        }
    }

    /// How the child was started, as the kernel recorded it
    /// (KERN_PROCARGS2): the path of the program it executed and its argv;
    /// nil once it was reaped (its pid may be another process's), or when it
    /// can't be read or is not UTF-8. Read under the lock, so the child
    /// can't be reaped meanwhile.
    func startedAs() -> (path: String, argv: [String])? {
        lock.withLock { exited ? nil : Self.processArguments(pid) }
    }

    static func processArguments(_ pid: pid_t) -> (path: String, argv: [String])? {
        var argmax: Int32 = 0
        var size = MemoryLayout<Int32>.size
        var mib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        guard sysctl(&mib, 2, &argmax, &size, nil, 0) == 0, argmax > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: Int(argmax))
        size = buf.count
        mib = [CTL_KERN, KERN_PROCARGS2, pid]
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size >= 4, size <= buf.count else { return nil }
        // int argc, the exec path, NUL padding, then argc NUL-terminated strings.
        let argc = buf.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        var i = 4
        func next() -> String? {
            guard i < size, let end = buf[i..<size].firstIndex(of: 0) else { return nil }
            defer { i = end + 1 }
            return String(validating: buf[i..<end], as: UTF8.self)
        }
        guard argc >= 0, let path = next() else { return nil }
        while i < size && buf[i] == 0 { i += 1 }
        var argv: [String] = []
        for _ in 0..<argc {
            guard let a = next() else { return nil }
            argv.append(a)
        }
        return (path, argv)
    }

    /// Lets a suspended child run (SIGCONT; see ProcessCLIRunner.resumed).
    func resume() { signal(SIGCONT) }

    /// Kills the child at once (SIGKILL), unless it already exited.
    func kill() { signal(SIGKILL) }

    /// Asks the child to end (SIGTERM, which the CLI treats as the user
    /// leaving a stream), unless it already exited.
    func terminate() { signal(SIGTERM) }

    /// Whether kill() was sent before the child was reaped: set under the
    /// lock before the signal, so it is seen by anyone waitExit returned to.
    var wasKilled: Bool { lock.withLock { killed } }
    private var killed = false

    private func signal(_ sig: Int32) {
        lock.withLock {
            guard !exited else { return }
            if sig == SIGKILL { killed = true }
            _ = Darwin.kill(pid, sig)
        }
    }

    /// Whether the child has run: made a system call (dyld makes dozens
    /// before main; a child still suspended has made none) or exited. Read
    /// under the lock, so a reaped pid is never read.
    func hasRun() -> Bool {
        lock.withLock {
            if exited { return true }
            var info = proc_taskinfo()
            let size = Int32(MemoryLayout<proc_taskinfo>.size)
            if proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &info, size) == size {
                return info.pti_syscalls_unix > 0 || info.pti_syscalls_mach > 0
            }
            // No task to read: a zombie (it exited), or not readable.
            var si = siginfo_t()
            return waitid(P_PID, id_t(pid), &si, WEXITED | WNOHANG | WNOWAIT) == 0 && si.si_pid == pid
        }
    }

    /// Blocks until the child exits and returns its exit code (128 + n
    /// for signal n). Safe to call more than once.
    func waitExit() -> Int32 {
        if let done = lock.withLock({ exited ? status : nil }) { return done }
        var info = siginfo_t()
        while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) != 0 && errno == EINTR {}
        return lock.withLock {
            if exited { return status }
            var st: Int32 = 0
            while waitpid(pid, &st, 0) == -1 && errno == EINTR {}
            let sig = st & 0x7f
            status = sig == 0 ? (st >> 8) & 0xff : 128 + sig
            exited = true
            return status
        }
    }
}
