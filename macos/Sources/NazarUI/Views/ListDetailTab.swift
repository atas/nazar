import SwiftUI

/// The scaffold of the SSH keys, Secrets and Kubernetes tabs: every item
/// on the left under a heading, with the actions that are about the list
/// and why it could not be read; the selected item's page on the right,
/// framed so it reads as that item's page, or empty() when none is
/// selected. A tab supplies only its rows, buttons and page.
struct ListDetailTab<Item: Identifiable, Row: View, Actions: View, Detail: View, Empty: View>: View where Item.ID == String {
    let heading: String
    let items: [Item]
    @Binding var selection: String?
    let error: String?
    /// The page's title ("Key: github").
    let title: (Item) -> String
    @ViewBuilder let row: (Item) -> Row
    @ViewBuilder let actions: () -> Actions
    @ViewBuilder let detail: (Item) -> Detail
    @ViewBuilder let empty: () -> Empty

    var body: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 8) {
                plain(heading).font(.headline)
                List(selection: $selection) {
                    ForEach(items) { item in
                        VStack(alignment: .leading) { row(item) }
                            .tag(item.id)
                    }
                }
                actions()
                if let e = error { plain(e).font(.caption).foregroundStyle(.red) }
            }
            .padding(.trailing, 8)
            // The list stays narrow; the page takes the rest.
            .frame(minWidth: 180, idealWidth: 220, maxWidth: 280)
            VStack(alignment: .leading, spacing: 8) {
                if let item = items.first(where: { $0.id == selection }) {
                    GroupBox {
                        detail(item)
                            .padding(6)
                            .frame(maxWidth: .infinity, alignment: .topLeading)
                    } label: {
                        plain(title(item)).font(.headline)
                    }
                } else {
                    empty()
                }
                Spacer()
            }
            .padding(.leading)
            .frame(minWidth: 480, maxWidth: .infinity, alignment: .topLeading)
        }
    }
}

/// Whether an optional is set, for an alert's isPresented: dismissing the
/// alert clears it.
func isSet<T>(_ value: Binding<T?>) -> Binding<Bool> {
    Binding(get: { value.wrappedValue != nil }, set: { if !$0 { value.wrappedValue = nil } })
}

extension View {
    /// The rule sheet of a tab: shown while editing is set.
    func ruleSheet(_ editing: Binding<RuleEdit?>, _ namedApps: [String]) -> some View {
        sheet(item: editing) { e in RuleSheet(edit: e, namedApps: namedApps) }
    }

    /// The alert before something that can't be undone, shown while item is
    /// set: button runs action on the item, Cancel does nothing. The title
    /// is a literal of the caller's (PresentationTests scans the calls).
    func confirmDestructive<T>(_ title: LocalizedStringKey, item: Binding<T?>, button: Text, message: Text,
                               action: @escaping (T) -> Void) -> some View {
        alert(title, isPresented: isSet(item)) {
            Button(role: .destructive) {
                if let v = item.wrappedValue { action(v) }
            } label: { button }
            Button("Cancel", role: .cancel) {}
        } message: { message }
    }
}

/// A small line under a row's name; nothing for an empty string.
struct Caption: View {
    let text: String
    let secondary: Bool

    init(_ s: String, secondary: Bool = false) {
        text = s
        self.secondary = secondary
    }

    var body: some View {
        if text.isEmpty {
            EmptyView()
        } else if secondary {
            plain(text).secondaryCaption()
        } else {
            plain(text).font(.caption)
        }
    }
}

/// One row per item, in order. A row's identity is its place in the list:
/// the items have no id of their own.
struct ForEachLine<T, Row: View>: View {
    let items: [T]
    @ViewBuilder let row: (T) -> Row

    init(_ items: [T], @ViewBuilder row: @escaping (T) -> Row) {
        self.items = items
        self.row = row
    }

    var body: some View {
        ForEach(Array(items.enumerated()), id: \.offset) { _, x in row(x) }
    }
}

/// A page's warnings, one line each.
struct WarningLines: View {
    let warnings: [String]
    init(_ warnings: [String]) { self.warnings = warnings }

    var body: some View {
        ForEachLine(warnings) { w in plain(w).font(.caption).foregroundStyle(.orange) }
    }
}

/// The command that fixes what the line above it says, to select and copy.
struct FixLine: View {
    let remedy: String
    init(_ remedy: String) { self.remedy = remedy }

    var body: some View {
        plain("fix: " + remedy).font(.caption).textSelection(.enabled)
    }
}

/// Says so when the rules block every app (a new secret or context).
struct BlockedNote: View {
    let policy: SSHKeyRules
    init(_ policy: SSHKeyRules) { self.policy = policy }

    var body: some View {
        if Presentation.blocksEveryApp(policy) { Text("Blocked for every app until you add a rule.").foregroundStyle(.orange) }
    }
}
