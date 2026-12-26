import Darwin
import MachO

/// nazar-agent started through a link to its executable (a package
/// manager's bin/nazar-agent, which it moves to the new version on an
/// upgrade). Foundation finds the main bundle from the path the process
/// was started by and does not follow a link there, so through a link the
/// agent would have no Info.plist, no name and no Resources. The agent
/// therefore runs itself again by its real path, first thing.
public enum LinkedLaunch {
    /// The real file of the executable at path, when a link is on the way
    /// to it; nil when path is that file already, or names nothing.
    public static func realExecutable(_ path: String) -> String? {
        guard path.hasPrefix("/"), let r = realpath(path, nil) else { return nil }
        defer { free(r) }
        let real = String(cString: r)
        return real == path ? nil : real
    }

    /// The path this process was started by, as the kernel has it.
    public static func executablePath() -> String? {
        var size = UInt32(0)
        _NSGetExecutablePath(nil, &size)
        var buf = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buf, &size) == 0 else { return nil }
        return String(cString: buf)
    }

    /// Runs the program at executable again by its real path when a link is
    /// on the way to it, and then does not return. argv[0] becomes
    /// executable, the path the agent was started by, which the core
    /// watches for an upgrade; the other arguments and the environment are
    /// kept. It returns when there is nothing to do or the exec failed (the
    /// agent then runs as it was started).
    public static func reexec(executable: String?, arguments: [String],
                              exec: (String, [String]) -> Void = LinkedLaunch.execv) {
        guard let executable, let real = realExecutable(executable) else { return }
        exec(real, [executable] + arguments.dropFirst())
    }

    /// execv(2).
    public static func execv(_ path: String, _ arguments: [String]) {
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { strdup($0) }
        argv.append(nil)
        _ = Darwin.execv(path, &argv)
        argv.forEach { free($0) }
    }
}
