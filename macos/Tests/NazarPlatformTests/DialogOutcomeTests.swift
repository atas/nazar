import CNazarBridge
import Foundation
import Testing
@testable import NazarPlatform

// Milestone 5: how a `dialog` gate ended reaches the Go core (and the
// audit log) through confirm's `allowed` output: 1 allows, 2 Deny, 3 Esc,
// 4 timed out, 5 closed without an answer. Nothing here shows a window,
// posts an event or turns on Secure Event Input (fakes from DialogGateTests).

/// A confirmer that answers with a fixed outcome.
final class OutcomeConfirmer: Confirmer, @unchecked Sendable {
    let outcome: ConfirmOutcome
    init(_ o: ConfirmOutcome) { outcome = o }
    func answer(_ prompt: PromptSpec) throws -> ConfirmOutcome { outcome }
}

@Suite(.serialized) struct DialogOutcomeTests {
    let q = DispatchQueue(label: "test.ui.outcome")

    /// A dialog that acts on nothing times out, possibly before it opened on
    /// a stalled machine, which is the same outcome: then there is no view
    /// and nothing to act on.
    func run(_ timeoutMillis: Int64 = 30000, _ act: (FakeView, FakeKeys) -> Void) -> ConfirmOutcome? {
        let h = DialogHarness(q)
        let (done, out) = h.answer(PromptSpec(title: "t", timeoutMillis: timeoutMillis))
        let end = Date().addingTimeInterval(openWait)
        var answered = false
        while !h.keys.active && !answered && Date() < end {
            answered = done.wait(timeout: .now() + 0.005) == .success
        }
        if let v = q.sync(execute: { h.views.value.last }) {
            act(v, h.keys)
        } else if !answered {
            Issue.record("the dialog neither opened nor answered in \(openWait) s")
            return nil
        }
        if !answered { done.wait() }
        return out.value
    }

    /// 1 is the only raw value that allows.
    @Test func rawValues() {
        #expect(ConfirmOutcome.allowed.rawValue == 1 && ConfirmOutcome.denied.rawValue == 0)
        #expect([ConfirmOutcome.denyButton, .escape, .timedOut, .closed].map(\.rawValue) == [2, 3, 4, 5])
    }

    /// The first way the dialog ended is the answer: a late Esc after Deny
    /// (or a late Deny after Esc) does not change it.
    @Test func firstWayWins() {
        #expect(run { v, k in v.deny(on: q); k.press(escapePress, on: q) } == .denyButton)
        #expect(run { v, k in k.press(escapePress, on: q); v.deny(on: q) } == .escape)
    }

    /// Esc denies even when Allow is armed.
    @Test func escapeWhileArmedIsEscape() {
        #expect(run { v, k in v.key(true, on: q); k.press(escapePress, on: q) } == .escape)
    }

    /// A confirmer that throws has no outcome: an error is never turned
    /// into one (least of all .allowed).
    @Test func aThrowingConfirmerStillThrows() {
        let c = ThrowingConfirmer(.failed("x"))
        #expect(throws: PlatformError.failed("x")) { try c.answer(PromptSpec(title: "t")) }
        #expect(c.calls == 1)
    }
}

extension BridgeTests {
    /// The outcome crosses the table as its raw value.
    @Test func confirmWritesHowTheDialogEnded() {
        for o: ConfirmOutcome in [.allowed, .denied, .denyButton, .escape, .timedOut, .closed] {
            var parts = Env.Parts()
            parts.dialog = OutcomeConfirmer(o)
            let e = Env(parts)
            var allowed: Int32 = -7
            #expect(call(Self.prompt) { e.cb.confirm($0, $1, &allowed) } == NZ_OK)
            #expect(allowed == o.rawValue)
        }
    }
}
