import Foundation

/// The confirm dialog on screen.
public protocol ConfirmView: AnyObject {
    /// Activates the app and orders the dialog front (S2).
    func show()
    func update(remaining: TimeInterval, ignoredSynthetic: Int)
    /// Enables or disables the Allow button. It starts disabled.
    func setAllowEnabled(_ enabled: Bool)
    func close()
}

/// What the dialog on screen reports to its gate. Every closure is called
/// on the gate's uiQueue.
public struct ConfirmActions {
    /// The Deny button was clicked (from any source: denying is safe).
    public let deny: () -> Void
    /// The Allow button sent its action, with how it was clicked.
    public let allow: (Click) -> Void
    /// The panel became (true) or stopped being (false) the key window of
    /// the active app, at this system uptime.
    public let keyChanged: (_ isKey: Bool, _ at: TimeInterval) -> Void

    public init(deny: @escaping () -> Void, allow: @escaping (Click) -> Void,
                keyChanged: @escaping (_ isKey: Bool, _ at: TimeInterval) -> Void) {
        self.deny = deny
        self.allow = allow
        self.keyChanged = keyChanged
    }
}

/// Delivers key presses while a dialog is up.
public protocol KeySource: AnyObject {
    func start(_ handler: @escaping (KeyPress) -> Void)
    func stop()
}

/// How a `dialog` gate ended (since Milestone 5). The raw values are the
/// `allowed` output of the confirm callback (nazar_bridge.h): 1 is the only
/// one that allows.
public enum ConfirmOutcome: Int32, Sendable {
    case denied = 0      // no reason given
    case allowed = 1
    case denyButton = 2
    case escape = 3
    case timedOut = 4    // the dialog's own countdown ran out (or waiting for its turn did)
    case closed = 5      // closed without an answer: another dialog took its place, or the UI was stuck
}

/// Platform.Confirm (`gate: dialog`).
public protocol Confirmer: AnyObject {
    /// The answer with how the dialog ended; only `.allowed` allows. A
    /// confirmer that can't tell how it was denied answers `.denied`.
    func answer(_ prompt: PromptSpec) throws -> ConfirmOutcome
}

/// The real dialog gate. One dialog at a time, with two buttons, Deny and
/// Allow. The answer is `.allowed` only for a hardware click on Allow whose
/// mouse-down came after the panel had been the key window of the active
/// app for `armDelay` without a break; Deny, Esc and the timeout answer
/// `.denyButton`, `.escape` and `.timedOut`. Secure Event Input is on
/// exactly while the dialog is up. All UI work runs on uiQueue (main in
/// nazar-agent); answer blocks only its calling thread and must never be
/// called on the main thread. A caller's deadline
/// counts from its call, so time spent waiting for another dialog is used
/// up.
///
/// Click-through and type-through: showing the panel activates the app, so
/// a click or keystrokes the user meant for another window can land in it,
/// and a local process can open a dialog at the moment it sees the user
/// about to click. Three things keep that from allowing. Allow stays
/// disabled until the panel has been key for `armDelay` (1 s), and is
/// disabled again, with the clock restarted, whenever the panel stops being
/// key, so a click in flight never meets an enabled button. The gate checks
/// the same rule itself from the click's mouse-down time, whatever state the
/// button is in (defense in depth). And the key monitor swallows every key,
/// so no keystroke can press a button; Esc denies, every other key does
/// nothing.
public final class DialogGate: Confirmer, @unchecked Sendable {
    public typealias MakeView = (PromptSpec, ConfirmActions) -> ConfirmView

    let makeView: MakeView
    let keys: KeySource
    let secureInput: SecureInput
    let uiQueue: DispatchQueue
    /// How long the panel must have been key, without a break, before Allow
    /// is enabled and a click on it counts.
    let armDelay: TimeInterval
    /// One caller holds the turn from before its dialog opens until after
    /// it is closed.
    private let turn = PromptTurn()
    /// The dialog on screen, if any. Touched only on uiQueue.
    private var current: Session?

    public init(makeView: @escaping MakeView, keys: KeySource, secureInput: SecureInput, uiQueue: DispatchQueue = .main,
                armDelay: TimeInterval = 1.0) {
        self.makeView = makeView
        self.keys = keys
        self.secureInput = secureInput
        self.uiQueue = uiQueue
        self.armDelay = max(0, armDelay)
    }

    public func answer(_ prompt: PromptSpec) throws -> ConfirmOutcome {
        guard !Thread.isMainThread else { throw PlatformError.failed("confirm called on the main thread") }
        // nil: waiting for another dialog used up the whole deadline.
        return turn.run(timeout: prompt.timeout) { remaining in ask(prompt, remaining: remaining) } ?? .timedOut
    }

    /// Shows the dialog on uiQueue and waits for its answer; the caller
    /// holds the turn and has `remaining` of its deadline left.
    private func ask(_ prompt: PromptSpec, remaining: TimeInterval) -> ConfirmOutcome {
        let deadline = Date().addingTimeInterval(remaining)
        let done = DispatchSemaphore(value: 0)
        let answer = Answer()
        uiQueue.async { [self] in
            // A UI queue that was stuck: the caller has given up, so no
            // dialog, and Secure Event Input is never turned on for it.
            guard deadline.timeIntervalSinceNow > 0 else {
                answer.value = .timedOut
                done.signal()
                return
            }
            // Never two dialogs, even if a stuck queue let the previous
            // caller's turn lapse before its dialog finished.
            current?.finish(.closed)
            let session = Session(gate: self, prompt: prompt, deadline: deadline) { outcome in
                answer.value = outcome
                done.signal()
            }
            current = session
            session.open()
        }
        // The UI side always finishes by the deadline; the extra margin only
        // guards against a stuck UI queue, which then counts as "no".
        if done.wait(timeout: .now() + remaining + 5) == .timedOut { return .closed }
        return answer.value
    }

    /// The caller's answer; written on uiQueue before `done` is signalled
    /// and read by the caller after it waited, so the semaphore orders it.
    private final class Answer: @unchecked Sendable {
        var value = ConfirmOutcome.denied
    }

    /// One dialog: its view, arming state, countdown timer and teardown.
    /// Every method runs on the gate's uiQueue. finish() runs once; late
    /// clicks, key presses, key changes and timer ticks are no-ops.
    private final class Session {
        let gate: DialogGate
        let prompt: PromptSpec
        let deadline: Date
        let onFinish: (ConfirmOutcome) -> Void
        var view: ConfirmView?
        var timer: DispatchSourceTimer?
        var finished = false
        /// System uptime since which the panel has been key without a
        /// break, or nil while it is not key. Allow is armed from
        /// keySince + armDelay.
        var keySince: TimeInterval?
        /// The one-shot that enables Allow when the arming time is reached.
        var armWork: DispatchWorkItem?
        /// What the view was last told about Allow.
        var allowEnabled = false
        /// Clicks on Allow that did not come from the mouse or trackpad.
        var ignoredSynthetic = 0

        init(gate: DialogGate, prompt: PromptSpec, deadline: Date, onFinish: @escaping (ConfirmOutcome) -> Void) {
            self.gate = gate
            self.prompt = prompt
            self.deadline = deadline
            self.onFinish = onFinish
        }

        /// Secure Event Input on, the key source listening and Allow
        /// disabled before the dialog is shown.
        func open() {
            gate.secureInput.enable()
            let actions = ConfirmActions(
                deny: { [weak self] in self?.finish(.denyButton) },
                allow: { [weak self] click in self?.clicked(click) },
                keyChanged: { [weak self] isKey, at in self?.keyChanged(isKey, at: at) })
            view = gate.makeView(prompt, actions)
            view?.setAllowEnabled(false)
            gate.keys.start { [weak self] press in self?.handle(press) }
            view?.show()
            let t = DispatchSource.makeTimerSource(queue: gate.uiQueue)
            t.schedule(deadline: .now(), repeating: .milliseconds(250))
            t.setEventHandler { [weak self] in self?.tick() }
            timer = t
            t.resume()
        }

        /// The panel became or stopped being key. Becoming key starts the
        /// arming clock (a repeat report while already key keeps it running);
        /// losing it disables Allow at once and drops the clock, so the full
        /// armDelay starts again the next time the panel is key.
        func keyChanged(_ isKey: Bool, at t: TimeInterval) {
            guard !finished else { return }
            if isKey {
                guard keySince == nil else { return }
                keySince = t
                scheduleArming()
            } else {
                keySince = nil
                cancelArming()
                setAllow(false)
            }
        }

        /// Enables Allow at keySince + armDelay with a one-shot, rather than
        /// waiting for the next countdown tick (which also re-checks).
        func scheduleArming() {
            cancelArming()
            guard let since = keySince else { return }
            let wait = since + gate.armDelay - ProcessInfo.processInfo.systemUptime
            let w = DispatchWorkItem { [weak self] in self?.refreshArming() }
            armWork = w
            gate.uiQueue.asyncAfter(deadline: .now() + max(0, wait), execute: w)
        }

        func cancelArming() {
            armWork?.cancel()
            armWork = nil
        }

        func refreshArming() {
            guard !finished else { return }
            let armed = isArmed(at: ProcessInfo.processInfo.systemUptime)
            setAllow(armed)
            // Woken a little early (timer slack): try again at the time.
            if !armed && keySince != nil { scheduleArming() }
        }

        func isArmed(at t: TimeInterval) -> Bool {
            guard let since = keySince else { return false }
            return t >= since + gate.armDelay
        }

        func setAllow(_ on: Bool) {
            guard on != allowEnabled else { return }
            allowEnabled = on
            view?.setAllowEnabled(on)
        }

        /// A click on Allow, judged here whatever the button's state: it
        /// allows only if both of its events came from the mouse or trackpad,
        /// the panel is key now, and the button went down after the panel had
        /// been key for armDelay (so a click that was in flight before the
        /// panel appeared or became key never counts). A synthetic click is
        /// ignored and counted; an early hardware click is just ignored.
        func clicked(_ click: Click) {
            guard !finished else { return }
            guard click.hardware else {
                ignoredSynthetic += 1
                tick()
                return
            }
            guard let down = click.downAt, isArmed(at: down) else { return }
            finish(.allowed)
        }

        /// Esc denies, from any source and with any modifiers: denying is
        /// always safe. Every other key does nothing (the monitor has
        /// already swallowed it).
        func handle(_ press: KeyPress) {
            guard !finished else { return }
            if press.isEscape { finish(.escape) }
        }

        func tick() {
            guard !finished else { return }
            let left = deadline.timeIntervalSinceNow
            if left <= 0 {
                finish(.timedOut)
            } else {
                setAllow(isArmed(at: ProcessInfo.processInfo.systemUptime))
                view?.update(remaining: left, ignoredSynthetic: ignoredSynthetic)
            }
        }

        func finish(_ outcome: ConfirmOutcome) {
            guard !finished else { return }
            finished = true
            timer?.cancel()
            timer = nil
            cancelArming()
            gate.keys.stop()
            gate.secureInput.disable()
            view?.close()
            view = nil
            if gate.current === self { gate.current = nil }
            onFinish(outcome)
        }
    }
}
