import Darwin
import Foundation

/// What the kernel recorded about a running program's signature when it
/// started, for a program whose file was replaced since (an app that
/// updated itself and was not restarted). Security.framework reads the
/// signing information from the file, so it can say nothing about such a
/// program; the kernel's record is of the code that runs, and no change on
/// disk touches it.
///
/// csops is in libSystem but not in the SDK, so nothing here trusts it to
/// stay as it is: a missing symbol, an error or an answer of another shape
/// is nil, and the caller is then as unidentified as without this file.
enum KernelCode {
    /// One csops query: the operation, and a buffer the kernel fills up to
    /// its size. 0 is success.
    typealias Query = (_ op: UInt32, _ buffer: UnsafeMutableRawBufferPointer) -> Int32

    // <sys/codesign.h> (XNU)
    static let opStatus: UInt32 = 0
    static let opCDHash: UInt32 = 5
    static let opIdentity: UInt32 = 11
    static let opTeamID: UInt32 = 14
    static let opValidationCategory: UInt32 = 17

    static let valid: UInt32 = 0x0000_0001
    static let adHoc: UInt32 = 0x0000_0002
    static let debugged: UInt32 = 0x1000_0000

    /// The categories whose certificate Apple issued to the team: the App
    /// Store (4) and Developer ID (6). The rest (ad hoc, self-signed,
    /// development, Apple's own) is never identified here. A team ID alone
    /// proves nothing: whoever signs a program writes that field.
    static let issuedByApple: Set<UInt32> = [4, 6]

    /// The identity of pid's running code, or nil unless the kernel says it
    /// is valid, not debugged, and signed with a certificate Apple issued.
    /// The cdhash is left empty, as for all code whose file was swapped:
    /// `nazar run`'s pins match nothing. The caller re-checks the
    /// generation afterwards.
    static func identity(pid: Int32) -> CodeIdentity? {
        guard pid > 0, let query = query(pid: pid) else { return nil }
        return identity(query)
    }

    static func identity(_ query: Query) -> CodeIdentity? {
        // The answers are separate calls: the same cdhash before and after
        // says they describe one program, not two around an exec.
        guard let before = bytes(query, opCDHash, 20),
              let status = number(query, opStatus),
              status & valid != 0, status & (adHoc | debugged) == 0,
              let category = number(query, opValidationCategory), issuedByApple.contains(category),
              let team = string(query, opTeamID), isTeamID(team),
              let id = string(query, opIdentity),
              bytes(query, opCDHash, 20) == before
        else { return nil }
        return CodeIdentity(signed: true, teamId: team, signingId: id, apple: false, adHoc: false, cdhash: Data())
    }

    typealias CsopsFn = @convention(c) (pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32
    /// RTLD_DEFAULT is ((void *) -2).
    private static let csops: CsopsFn? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csops")
        .map { unsafeBitCast($0, to: CsopsFn.self) }

    static func query(pid: Int32, fn: CsopsFn? = csops) -> Query? {
        guard let fn else { return nil }
        return { op, buffer in fn(pid, op, buffer.baseAddress, buffer.count) }
    }

    /// size bytes, or nil on an error or an answer that is all zeros.
    private static func bytes(_ query: Query, _ op: UInt32, _ size: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: size)
        guard out.withUnsafeMutableBytes({ query(op, $0) }) == 0, out.contains(where: { $0 != 0 }) else { return nil }
        return out
    }

    private static func number(_ query: Query, _ op: UInt32) -> UInt32? {
        bytes(query, op, 4)?.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
    }

    /// A string answer: 4 zero bytes, the whole length as a big-endian
    /// UInt32, then the string and its NUL.
    private static func string(_ query: Query, _ op: UInt32) -> String? {
        guard let b = bytes(query, op, 1024), b[0..<4].allSatisfy({ $0 == 0 }) else { return nil }
        let length = b[4..<8].reduce(0) { $0 << 8 | Int($1) }
        guard length > 9, length <= b.count, b[length - 1] == 0 else { return nil }
        let text = b[8..<(length - 1)]
        guard text.allSatisfy({ $0 > 0x20 && $0 < 0x7f }) else { return nil }
        return String(decoding: text, as: UTF8.self)
    }

    private static func isTeamID(_ s: String) -> Bool {
        s.utf8.count == 10 && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5a).contains($0) }
    }
}
