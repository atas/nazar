import AppKit
import Foundation

/// NSEvent local monitor for key-down events while the dialog is up. It
/// swallows every key-down the app receives (returns nil), so typing that
/// lands in the panel can never reach a button; the gate only looks for
/// Escape.
public final class LocalKeyMonitor: KeySource {
    private var monitor: Any?
    public init() {}

    /// The KeyPress for a key-down NSEvent: its key code.
    public static func keyPress(_ e: NSEvent) -> KeyPress {
        KeyPress(keyCode: e.keyCode)
    }

    public func start(_ handler: @escaping (KeyPress) -> Void) {
        stop()
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown]) { e in
            handler(LocalKeyMonitor.keyPress(e))
            return nil // never let the key reach anything else
        }
    }

    public func stop() {
        if let m = monitor { NSEvent.removeMonitor(m) }
        monitor = nil
    }
}

/// The Allow button: only a click with the mouse or trackpad can answer
/// through it. mouseDown(with:) records the down event for the length of
/// AppKit's tracking loop (super sends the action on a mouse-up inside the
/// button), and click() pairs it with the mouse-up AppKit is handling. Any
/// other way to send the action (performClick, an Accessibility press if
/// one got through) finds no recorded mouse-down and yields a non-hardware
/// click, which the gate ignores and counts. An Accessibility client's
/// AXPress is refused outright; the button never takes keyboard focus and
/// has no key equivalent, so Space and Return never press it; and it does
/// not accept the first mouse, so the click that activates the panel is not
/// delivered to it.
final class HardwareButton: NSButton {
    /// The mouse-down being tracked, set only inside mouseDown(with:).
    private var down: NSEvent?

    override func mouseDown(with event: NSEvent) {
        down = event
        defer { down = nil }
        super.mouseDown(with: event)
    }

    /// The click that sent the action now.
    func click() -> Click {
        guard let d = down, d.type == .leftMouseDown else { return Click(hardware: false, downAt: nil) }
        guard let up = NSApp.currentEvent, up.type == .leftMouseUp, up.timestamp >= d.timestamp else {
            return Click(hardware: false, downAt: d.timestamp)
        }
        return Click(hardware: Self.isHardware(d) && Self.isHardware(up), downAt: d.timestamp)
    }

    static func isHardware(_ e: NSEvent) -> Bool { e.cgEvent.map(HardwareInput.isHardware) ?? false }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { false }
    override func accessibilityPerformPress() -> Bool { false }
}

/// The AppKit dialog: who is asking and what for, the countdown, then
/// [Deny] [Allow] (Allow on the right, as on macOS). Allow starts disabled;
/// the gate enables it once the panel has been key long enough. The panel
/// reports every change of key status (its own become/resign key, and the
/// app becoming or resigning active) to the gate. Built and used on the
/// main thread (the app's uiQueue); a presenter puts it on screen (S2:
/// activate and order front explicitly).
public final class ConfirmPanel: NSObject, ConfirmView {
    public let panel: NSPanel
    let presenter: WindowPresenter
    let status: NSTextField
    let allow: HardwareButton
    let deny: NSButton
    let actions: ConfirmActions
    private var observers: [NSObjectProtocol] = []

    public init(prompt: PromptSpec, presenter: WindowPresenter, actions: ConfirmActions) {
        self.presenter = presenter
        self.actions = actions
        panel = PanelLayout.panel(size: NSSize(width: 520, height: 240), style: [.titled], level: .modalPanel, title: "nazar 🧿")
        status = NSTextField(labelWithString: "")
        status.textColor = .secondaryLabelColor
        // No key equivalents: neither Return, Space nor Escape presses a
        // button (Esc reaches the gate through the key monitor).
        deny = NSButton(title: "Deny", target: nil, action: nil)
        deny.keyEquivalent = ""
        allow = HardwareButton(title: "Allow", target: nil, action: nil)
        allow.keyEquivalent = ""
        allow.refusesFirstResponder = true
        allow.isEnabled = false
        let buttons = ConfirmPanel.buttons(deny, allow)
        let stack = PanelLayout.stack(ConfirmPanel.rows(prompt) + [status, buttons])
        panel.contentView = stack
        buttons.trailingAnchor.constraint(equalTo: stack.trailingAnchor, constant: -20).isActive = true
        super.init()
        deny.target = self
        deny.action = #selector(denyPressed)
        allow.target = self
        allow.action = #selector(allowPressed)
        observeKey()
        panel.center()
    }

    /// What the prompt says, top down: the unknown-app warning when nazar
    /// could not tell who asks, the title, then the core's lines.
    private static func rows(_ prompt: PromptSpec) -> [NSView] {
        var rows: [NSView] = []
        if prompt.unknown {
            let h = NSTextField(labelWithString: "⚠️ Unknown app: nazar could not tell which app is asking")
            h.textColor = .systemRed
            h.font = .boldSystemFont(ofSize: 15)
            rows.append(h)
        }
        let title = NSTextField(wrappingLabelWithString: prompt.title)
        title.font = .boldSystemFont(ofSize: 14)
        rows.append(title)
        return rows + CodeBox.rows(prompt.lines, commandLine: prompt.commandLine)
    }

    /// [Deny] [Allow], at the trailing edge.
    private static func buttons(_ deny: NSButton, _ allow: NSButton) -> NSStackView {
        let buttons = NSStackView()
        buttons.orientation = .horizontal
        buttons.addView(deny, in: .trailing)
        buttons.addView(allow, in: .trailing)
        return buttons
    }

    /// Reports every change of key status: the panel's own, and the app's.
    private func observeKey() {
        // What to observe, on what, and what it reports: nil asks the panel.
        let changes: [(name: Notification.Name, object: Any?, reports: Bool?)] = [
            (NSWindow.didBecomeKeyNotification, panel, nil), (NSWindow.didResignKeyNotification, panel, false),
            (NSApplication.didBecomeActiveNotification, nil, nil), (NSApplication.didResignActiveNotification, nil, false),
        ]
        observers = changes.map { change in
            NotificationCenter.default.addObserver(forName: change.name, object: change.object, queue: nil) { [weak self] _ in
                self?.reportKey(change.reports)
            }
        }
    }

    deinit { removeObservers() }

    private func removeObservers() {
        for o in observers { NotificationCenter.default.removeObserver(o) }
        observers = []
    }

    /// Tells the gate whether the panel is the key window of the active app
    /// now (`isKey` overrides the check, for the resign notifications).
    func reportKey(_ isKey: Bool? = nil) {
        let key = isKey ?? (panel.isKeyWindow && NSApp.isActive)
        actions.keyChanged(key, ProcessInfo.processInfo.systemUptime)
    }

    @objc func denyPressed() { actions.deny() }
    @objc func allowPressed() { actions.allow(allow.click()) }

    public func show() {
        presenter.present(panel)
        reportKey()
    }

    public func update(remaining: TimeInterval, ignoredSynthetic: Int) {
        var s = "Denied automatically in \(Int(remaining.rounded(.up))) s"
        if ignoredSynthetic > 0 { s += " · ignored \(ignoredSynthetic) click(s) that did not come from the mouse or trackpad" }
        status.stringValue = s
    }

    public func setAllowEnabled(_ enabled: Bool) { allow.isEnabled = enabled }

    public func close() {
        removeObservers()
        allow.isEnabled = false
        presenter.dismiss(panel)
    }
}
