import Foundation

/// Runs a closure on the main actor in the order the stream delivered them
/// (DispatchQueue.main is FIFO; a Task per line is not ordered).
func onMain(_ body: @escaping @MainActor @Sendable () -> Void) {
    DispatchQueue.main.async { MainActor.assumeIsolated { body() } }
}

/// A weak reference a stream's @Sendable callbacks can hold.
final class Weak<T: AnyObject>: @unchecked Sendable {
    weak var value: T?
    init(_ v: T) { value = v }
}

/// One model's `--follow` stream and which one is current. Each stream
/// has a number (next()); its lines and its exit reach the model on the
/// main actor, in order, and only while no later number was taken: a
/// stopped child exits a little later, and its exit must not disconnect
/// or restart its successor. Let go of, it stops its stream (SIGTERM to
/// the CLI child): no `--follow` child outlives the model that started it.
@MainActor
final class FollowStream {
    private var stream: CLIStream?
    /// How many numbers were taken.
    private(set) var generation = 0

    deinit { stream?.stop() }

    /// Stops the running stream and takes the number of the next one.
    func next() -> Int {
        stream?.stop()
        generation += 1
        return generation
    }

    func isCurrent(_ n: Int) -> Bool { n == generation }

    /// Starts following action as stream number n.
    func follow(_ n: Int, _ client: CLIClient, _ action: UIAction,
                onObject: @escaping @MainActor @Sendable (CLIObject) -> Void,
                onExit: @escaping @MainActor @Sendable (Int32) -> Void) {
        let me = Weak(self)
        stream = client.follow(action, onObject: { o in
            onMain { if me.value?.isCurrent(n) == true { onObject(o) } }
        }, onExit: { code in
            onMain { if me.value?.isCurrent(n) == true { onExit(code) } }
        })
    }

    /// Stops the stream. With advance, what is still on its way from it,
    /// or from a read before it, is dropped too.
    func stop(advance: Bool = false) {
        if advance { generation += 1 }
        stream?.stop()
        stream = nil
    }
}

/// The Approvals tab and the menu bar's count (spec 6.1): what is approved
/// right now, live from `nazar status --follow --json`, plus the config
/// state that stream's first object carries (a staged change, vault items
/// Nazar.app runs without). Revoke one or all.
@MainActor
public final class ApprovalsModel: ObservableObject {
    public let client: CLIClient
    public let changes: ChangeRunner
    @Published public private(set) var approvals: [Approval] = []
    @Published public private(set) var status: Status?
    @Published public private(set) var connected = false
    @Published public private(set) var error: String?
    private let stream = FollowStream()
    /// When set, a stream that ended is started again after this many
    /// seconds (the menu bar's count follows Nazar.app's core from its
    /// start, before the control socket listens, and across hiccups).
    public var reconnectAfter: TimeInterval?
    /// How many times start() ran (tests).
    public var starts: Int { stream.generation }

    public init(client: CLIClient, changes: ChangeRunner) {
        self.client = client
        self.changes = changes
    }

    public var count: Int { approvals.count }

    /// Starts following (again). The first object is a Status, then one
    /// Approval per change with event "added" or "removed".
    public func start() {
        let mine = stream.next()
        (connected, error) = (true, nil)
        stream.follow(mine, client, .followStatus, onObject: { [weak self] in self?.apply($0) },
                      onExit: { [weak self] in self?.ended($0) })
    }

    /// The stream started before a stop() still speaks until it exits.
    public func stop() { stream.stop() }

    /// Reads the status once (`nazar status --json`): the stream sends the
    /// config state (a staged change, vault items, the client-side
    /// findings) only in its first object, so the window reads it again
    /// when it is shown and after every change it makes.
    public func refreshStatus() async {
        let out = await client.call(.status)
        if let s = out.first(Kind.status, as: Status.self) { show(s) }
    }

    /// Takes over a status: the config state and the approvals it lists.
    private func show(_ s: Status) {
        status = s
        approvals = s.approvals
    }

    /// What the window re-reads every few seconds while on screen: whether
    /// a change is staged (`nazar config check --json`), so the banner
    /// goes when it is approved elsewhere. Not `nazar status`, whose
    /// client-side checks run ssh (and `Match exec` commands), git and the
    /// other agent: those run only when a person or the window asks.
    public func refreshStaged() async {
        let out = await client.call(.configCheck)
        if let c = out.first(Kind.configCheck, as: ConfigCheck.self) { status?.staged = c.staged }
    }

    func apply(_ o: CLIObject) {
        switch o.kind {
        case Kind.status:
            if let s = o.decode(Status.self) { show(s) }
        case Kind.approval:
            guard let a = o.decode(Approval.self) else { return }
            approvals.removeAll { $0.identity == a.identity }
            if a.event == "added" { approvals.append(a) }
        case Kind.problem:
            error = o.decode(Problem.self)?.message
        default:
            break
        }
    }

    func ended(_ code: Int32) {
        connected = false
        if error == nil {
            error = code == 5 ? "nazar-agent isn't running" : "the approval stream ended (status \(code))"
        }
        if let delay = reconnectAfter {
            let me = Weak(self)
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
                MainActor.assumeIsolated {
                    if let m = me.value, !m.connected, m.reconnectAfter != nil { m.start() }
                }
            }
        }
    }

    /// The command that revokes one approval: its terminal session, its
    /// app, or else every approval of its key.
    public func revokeAction(_ a: Approval) -> UIAction {
        if a.scopeId.hasPrefix("session:") { return .revokeSession(String(a.scopeId.dropFirst("session:".count))) }
        if a.scopeId.hasPrefix("app:"), let app = a.app, !app.isEmpty { return .revokeApp(app) }
        return .revokeKey(a.target.hasPrefix("ssh:") ? String(a.target.dropFirst(4)) : a.target)
    }

    @discardableResult
    public func revoke(_ a: Approval) async -> ChangeResult {
        await changes.perform(revokeAction(a), done: "Revoked")
    }

    @discardableResult
    public func revokeAll() async -> ChangeResult {
        await changes.perform(.revokeAll, done: "Revoked all approvals")
    }
}

/// The Activity tab (spec 6.1): the audit log, live from `nazar log
/// --follow --json` after the last hour from `nazar log --since 1h`, with
/// filters. Every field is audit-log text: show it through PlainText.
@MainActor
public final class ActivityModel: ObservableObject {
    public let client: CLIClient
    /// Newest first, at most maxEvents.
    @Published public private(set) var events: [AuditEvent] = []
    @Published public private(set) var error: String?
    @Published public var text = ""
    @Published public var decision = ""
    public static let maxEvents = 2000
    /// start() and stop() each take a number: a stream, or the read
    /// before it, speaks only while nothing came after it.
    private let stream = FollowStream()

    public init(client: CLIClient) { self.client = client }

    public func start() async {
        let mine = stream.next()
        let out = await client.call(.log(since: "1h"))
        guard stream.isCurrent(mine) else { return } // stopped or started again meanwhile
        if case .ok(let objs) = out {
            events = objs.compactMap(\.auditEvent).reversed()
            trim()
            error = nil
        } else {
            error = out.problem?.message ?? "could not read the log"
        }
        stream.follow(mine, client, .followLog, onObject: { [weak self] in self?.add($0) },
                      onExit: { [weak self] in self?.streamEnded($0) })
    }

    public func stop() { stream.stop(advance: true) }

    func streamEnded(_ code: Int32) {
        if code != 0 && error == nil { error = "the log stream ended (status \(code))" }
    }

    func add(_ o: CLIObject) {
        guard let e = o.auditEvent else { return }
        events.insert(e, at: 0)
        trim()
    }

    private func trim() {
        if events.count > Self.maxEvents { events.removeLast(events.count - Self.maxEvents) }
    }

    /// What the Activity list shows: the filtered events, repeats folded.
    public var lines: [ActivityLine] { ActivityLine.fold(filtered) }

    /// The events the filters let through: decision equal, text anywhere in
    /// target, app, chain or reason (case-insensitive).
    public var filtered: [AuditEvent] {
        let needle = text.lowercased()
        return events.filter { e in
            (decision.isEmpty || e.fields["decision"] == decision)
                && (needle.isEmpty || ["target", "app", "chain", "reason", "receiver", "command"].contains { e.fields[$0]?.lowercased().contains(needle) ?? false })
        }
    }
}
