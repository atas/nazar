import AppKit

/// Puts a window on screen. Spike S2: from an LSUIElement app started by a
/// LaunchAgent an NSAlert returned without being shown, so every window
/// nazar shows explicitly activates the app and orders the window front.
public protocol WindowPresenter: AnyObject {
    func present(_ window: NSWindow)
    func dismiss(_ window: NSWindow)
}

/// The real presenter: never used by a test (it activates the app).
public final class AppKitPresenter: WindowPresenter {
    public init() {}
    public func present(_ window: NSWindow) {
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }
    public func dismiss(_ window: NSWindow) {
        window.orderOut(nil)
    }
}

/// Collects every NSTextField's text and every NSButton's title under a
/// view (tests, and checking by hand what is on screen). This
/// reads the view objects directly, not the Accessibility tree.
public enum ViewText {
    /// Every view of one type at or under v, in the order they are laid out.
    public static func all<V: NSView>(_ type: V.Type, under v: NSView) -> [V] {
        ((v as? V).map { [$0] } ?? []) + v.subviews.flatMap { all(type, under: $0) }
    }

    public static func labels(_ v: NSView) -> [String] { all(NSTextField.self, under: v).map(\.stringValue) }

    public static func buttons(_ v: NSView) -> [String] { all(NSButton.self, under: v).map(\.title) }
}

/// What nazar's two panels (the dialog and the block warning) share: a
/// panel that shows on every space and stays when the app is not active,
/// and its rows in one padded column. Level, style and what the rows are
/// stay each panel's own.
enum PanelLayout {
    static func panel(size: NSSize, style: NSWindow.StyleMask, level: NSWindow.Level, title: String) -> NSPanel {
        let panel = NSPanel(contentRect: NSRect(origin: .zero, size: size), styleMask: style, backing: .buffered, defer: true)
        panel.title = title
        panel.level = level
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        return panel
    }

    static func stack(_ rows: [NSView]) -> NSStackView {
        let stack = NSStackView(views: rows)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.edgeInsets = NSEdgeInsets(top: 16, left: 20, bottom: 16, right: 20)
        return stack
    }
}
