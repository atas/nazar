import Darwin
import Foundation
import Testing
@testable import NazarPlatform

/// A program whose file was replaced while it runs: an app that updated
/// itself keeps its identity, a program hiding behind another's file gets
/// none, and a csops that changed or went away identifies nobody.
@Suite struct KernelCodeTests {
    // MARK: real processes

    /// A running copy of gofmt (Developer ID code), blocked reading stdin.
    private func developerIDProgram(_ dir: URL) throws -> (tool: URL, process: Sleeper, before: CodeIdentity) {
        let tool = dir.appendingPathComponent("app")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: try goToolchainGofmt()), to: tool)
        let p = try Sleeper(tool, arguments: [])
        let before = CodeSigning.identity(pid: p.pid)
        try #require(before.signed && before.teamId.count == 10 && !before.cdhash.isEmpty)
        return (tool, p, before)
    }

    private func expectSameDeveloper(_ id: CodeIdentity, _ before: CodeIdentity) {
        #expect(id.signed && !id.apple && !id.adHoc)
        #expect(id.teamId == before.teamId && id.signingId == before.signingId)
        #expect(id.cdhash.isEmpty) // never one that Security did not check
    }

    @Test func updatedProgramKeepsItsIdentity() throws {
        let dir = try tempDir("nzkc")
        defer { try? FileManager.default.removeItem(at: dir) }
        let (tool, p, before) = try developerIDProgram(dir)
        defer { p.kill() }
        let update = try adHocTool(dir, "update", of: "/bin/sleep", identifier: "dev.nazar.test.update")
        #expect(rename(update.path, tool.path) == 0)

        expectSameDeveloper(CodeSigning.identity(pid: p.pid), before)
        // what the core is given
        let record = try ProcessResolver(gui: NoApps()).process(ProcessRef(pid: p.pid, generation: 0))
        expectSameDeveloper(record.code, before)
    }

    @Test func programWithARemovedFileKeepsItsIdentity() throws {
        let dir = try tempDir("nzkc")
        defer { try? FileManager.default.removeItem(at: dir) }
        let (tool, p, before) = try developerIDProgram(dir)
        defer { p.kill() }
        try FileManager.default.removeItem(at: tool)
        expectSameDeveloper(CodeSigning.identity(pid: p.pid), before)
    }

    /// The attack: a program starts, then puts the genuine one at its path.
    @Test func fakeBehindAGenuineFileIsNotIdentified() throws {
        let dir = try tempDir("nzkc")
        defer { try? FileManager.default.removeItem(at: dir) }
        let gofmt = URL(fileURLWithPath: try goToolchainGofmt())
        let genuineId = try #require(CodeSigning.staticIdentity(path: gofmt.path))
        let fake = try adHocTool(dir, "app", of: "/bin/sleep", identifier: genuineId.signingId)
        let genuine = dir.appendingPathComponent("genuine")
        try FileManager.default.copyItem(at: gofmt, to: genuine)
        let p = try Sleeper(fake)
        defer { p.kill() }
        #expect(rename(genuine.path, fake.path) == 0)
        #expect(CodeSigning.staticIdentity(path: fake.path)?.teamId == genuineId.teamId) // the bait is in place

        let id = CodeSigning.identity(pid: p.pid)
        #expect(!id.signed && !id.apple && id.cdhash.isEmpty)
        #expect(KernelCode.identity(pid: p.pid) == nil)
        let record = try ProcessResolver(gui: NoApps()).process(ProcessRef(pid: p.pid, generation: 0))
        #expect(!record.code.signed)
    }

    @Test func onlyCertificatesAppleIssuedToATeamCount() throws {
        let dir = try tempDir("nzkc")
        defer { try? FileManager.default.removeItem(at: dir) }
        let adHoc = try Sleeper(try adHocTool(dir, "t", of: "/bin/sleep", identifier: "dev.nazar.test.t"))
        defer { adHoc.kill() }
        let apple = try Sleeper()
        defer { apple.kill() }
        #expect(KernelCode.identity(pid: adHoc.pid) == nil)
        #expect(KernelCode.identity(pid: apple.pid) == nil)
        for pid: Int32 in [0, -1, 999_999] { #expect(KernelCode.identity(pid: pid) == nil) }
        #expect(CodeSigning.identity(pid: apple.pid).apple) // the usual check still answers
    }

    // MARK: answers of any shape

    /// A csops that answers op with these bytes, and fails when it has none.
    private final class FakeKernel {
        var answers: [UInt32: [UInt8]] = [
            KernelCode.opStatus: le(0x2201_5311),
            KernelCode.opCDHash: [UInt8](repeating: 0x33, count: 20),
            KernelCode.opIdentity: blob("com.googlecode.iterm2"),
            KernelCode.opTeamID: blob("H7V7XYVQ7D"),
            KernelCode.opValidationCategory: le(6),
        ]
        var hashes: [[UInt8]] = [] // taken before answers, one per query
        func query(_ op: UInt32, _ buffer: UnsafeMutableRawBufferPointer) -> Int32 {
            let answer = op == KernelCode.opCDHash && !hashes.isEmpty ? hashes.removeFirst() : answers[op]
            guard let answer else { return -1 }
            buffer.copyBytes(from: answer.prefix(buffer.count))
            return 0
        }
        var identity: CodeIdentity? { KernelCode.identity(query) }
    }

    private static func le(_ n: UInt32) -> [UInt8] { withUnsafeBytes(of: n.littleEndian) { Array($0) } }
    private static func blob(_ s: String, header: UInt32 = 0, length: Int? = nil, end: [UInt8] = [0]) -> [UInt8] {
        let n = UInt32(length ?? s.utf8.count + 9)
        return withUnsafeBytes(of: header) { Array($0) } + withUnsafeBytes(of: n.bigEndian) { Array($0) } + Array(s.utf8) + end
    }

    @Test func goodAnswers() throws {
        let id = try #require(FakeKernel().identity)
        #expect(id.signed && id.teamId == "H7V7XYVQ7D" && id.signingId == "com.googlecode.iterm2")
        let store = FakeKernel()
        store.answers[KernelCode.opValidationCategory] = Self.le(4)
        #expect(store.identity != nil)
    }

    @Test func missingCsopsIdentifiesNobody() {
        #expect(KernelCode.query(pid: getpid(), fn: nil) == nil)
    }

    @Test func anyFailingOperationIdentifiesNobody() {
        for op in FakeKernel().answers.keys {
            let k = FakeKernel()
            k.answers[op] = nil
            #expect(k.identity == nil, "op \(op) fails")
            k.answers[op] = []
            #expect(k.identity == nil, "op \(op) succeeds and writes nothing")
            k.answers[op] = [UInt8](repeating: 0xff, count: 4096)
            if op != KernelCode.opCDHash { #expect(k.identity == nil, "op \(op) answers 0xff") }
        }
    }

    @Test func untrustedStatusAndCategoriesAreRefused() {
        for status: UInt32 in [0x2201_5310, 0x2201_5313, 0x3201_5311] { // not valid, ad hoc, debugged
            let k = FakeKernel()
            k.answers[KernelCode.opStatus] = Self.le(status)
            #expect(k.identity == nil, "status \(String(status, radix: 16))")
        }
        for category: UInt32 in [0, 1, 2, 3, 5, 7, 8, 9, 10, 11, 0x0600_0000] {
            let k = FakeKernel()
            k.answers[KernelCode.opValidationCategory] = Self.le(category)
            #expect(k.identity == nil, "category \(category)")
        }
    }

    @Test func malformedStringsAreRefused() {
        let bad: [(String, [UInt8])] = [
            ("another header", Self.blob("H7V7XYVQ7D", header: 1)),
            ("no header", Array("H7V7XYVQ7D".utf8) + [0]),
            ("length 0", Self.blob("H7V7XYVQ7D", length: 0)),
            ("length of the header only", Self.blob("H7V7XYVQ7D", length: 8)),
            ("empty string", Self.blob("")),
            ("length past the buffer", Self.blob("H7V7XYVQ7D", length: 1025)),
            ("largest length", Self.blob("H7V7XYVQ7D", length: Int(UInt32.max))),
            ("no NUL", Self.blob("H7V7XYVQ7D", end: [0x41])),
            ("a NUL inside", Self.blob("H7V7\0YVQ7D")),
            ("a control character", Self.blob("H7V7\nYVQ7D")),
            ("not ASCII", Self.blob("H7V7XYVQé")),
        ]
        for (what, answer) in bad {
            for op in [KernelCode.opTeamID, KernelCode.opIdentity] {
                let k = FakeKernel()
                k.answers[op] = answer
                #expect(k.identity == nil, "\(what), op \(op)")
            }
        }
        for team in ["H7V7XYVQ7", "H7V7XYVQ7DD", "h7v7xyvq7d", "apple"] {
            let k = FakeKernel()
            k.answers[KernelCode.opTeamID] = Self.blob(team)
            #expect(k.identity == nil, "team \(team)")
        }
    }

    @Test func anExecBetweenTheAnswersIsRefused() {
        let k = FakeKernel()
        k.hashes = [[UInt8](repeating: 1, count: 20), [UInt8](repeating: 2, count: 20)]
        #expect(k.identity == nil)
    }
}
