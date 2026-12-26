import Darwin
import Foundation
import Testing
@testable import NazarPlatform

// nazar-agent started through a link runs itself again by its real path
// (LinkedLaunch), with argv[0] the link: without that the agent has no
// main bundle, and the core does not know the path to watch for an upgrade.
@Suite struct LinkedLaunchTests {
    /// A folder with a file `real/nazar-agent` and a link `bin/nazar-agent`
    /// to it, both by resolved paths (/var is /private/var).
    func world(_ body: (_ real: String, _ link: String) throws -> Void) throws {
        let made = FileManager.default.temporaryDirectory.appendingPathComponent("nazar-ll-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: made, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: made) }
        let r = try #require(realpath(made.path, nil))
        defer { free(r) }
        let dir = URL(fileURLWithPath: String(cString: r))
        for sub in ["real", "bin"] {
            try FileManager.default.createDirectory(at: dir.appendingPathComponent(sub), withIntermediateDirectories: true)
        }
        let real = dir.appendingPathComponent("real/nazar-agent")
        try Data("x".utf8).write(to: real)
        let link = dir.appendingPathComponent("bin/nazar-agent")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        try body(real.path, link.path)
    }

    @Test func aLinkResolvesToItsFileAndAFileToNothing() throws {
        try world { real, link in
            #expect(LinkedLaunch.realExecutable(link) == real)
            #expect(LinkedLaunch.realExecutable(real) == nil)
            #expect(LinkedLaunch.realExecutable("bin/nazar-agent") == nil, "a relative path is not followed")
            try FileManager.default.removeItem(atPath: real)
            #expect(LinkedLaunch.realExecutable(link) == nil, "a link that names nothing")
        }
    }

    @Test func runsAgainByTheRealPathAndKeepsTheLinkAsArgv0() throws {
        try world { real, link in
            var calls: [(String, [String])] = []
            let exec: (String, [String]) -> Void = { calls.append(($0, $1)) }
            // argv[0] may be anything (a relative name): the link is what is kept.
            LinkedLaunch.reexec(executable: link, arguments: ["nazar-agent", "a", "b"], exec: exec)
            #expect(calls.count == 1 && calls.first?.0 == real && calls.first?.1 == [link, "a", "b"])
            calls = []
            LinkedLaunch.reexec(executable: real, arguments: [real], exec: exec)
            LinkedLaunch.reexec(executable: nil, arguments: [real], exec: exec)
            #expect(calls.isEmpty, "started by its real path: nothing to do, so no loop")
        }
    }

    @Test func knowsThePathThisProcessWasStartedBy() {
        let path = LinkedLaunch.executablePath()
        #expect(path?.hasPrefix("/") == true && FileManager.default.isExecutableFile(atPath: path ?? ""))
    }
}
