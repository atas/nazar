import AppKit
import SwiftUI

// MARK: SSH keys

struct KeysTab: View {
    @ObservedObject var model: KeysModel
    let namedApps: [String]
    @State private var selection: String?

    init(model: KeysModel, namedApps: [String], selection: String? = nil) {
        self.model = model
        self.namedApps = namedApps
        _selection = State(initialValue: selection)
    }
    @State private var creating = false
    @State private var editing: RuleEdit?
    @State private var confirmDelete: SSHKey?

    var body: some View {
        ListDetailTab(heading: "List of SSH keys", items: model.keys, selection: $selection, error: model.error,
                      title: { "Key: " + $0.name }) { k in
            plain(k.name).bold()
            let state = Presentation.keyState(k)
            if !state.isEmpty { plain(state).font(.caption) }
            let badge = Presentation.keyBadge(k)
            if !badge.isEmpty { plain(badge).font(.caption).foregroundStyle(.secondary) }
            let lock = Presentation.lockBadge(k)
            if !lock.isEmpty { plain(lock).font(.caption).foregroundStyle(.secondary) }
        } actions: {
            HStack {
                Button("New key…") { creating = true }
                Button("Refresh") { Task { await model.refresh() } }
            }
        } detail: { k in
            KeyDetail(key: k, model: model, editing: $editing, confirmDelete: $confirmDelete)
        } empty: {
            Text("Select a key on the left").foregroundStyle(.secondary)
        }
        .task { await model.refresh() }
        .sheet(isPresented: $creating) { NewKeySheet(model: model) }
        .ruleSheet($editing, namedApps)
        .confirmDestructive("Delete this key?", item: $confirmDelete, button: Text("Delete"),
                            message: Text("The key is destroyed in the Secure Enclave; nazar asks for Touch ID / Watch / password first. This can't be undone.")) { k in
            Task { await model.delete(k) }
        }
    }
}

struct KeyDetail: View {
    let key: SSHKey
    let model: KeysModel
    @Binding var editing: RuleEdit?
    @Binding var confirmDelete: SSHKey?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            plain(key.fingerprint ?? "").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            HStack {
                ForEach([Presentation.keyBadge(key), Presentation.lockBadge(key)].filter { !$0.isEmpty }, id: \.self) { badge in
                    plain(badge).font(.caption).bold()
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.15), in: Capsule())
                }
            }
            if !key.usable {
                plain(key.unusableReason ?? "").foregroundStyle(.red)
                FixLine(key.remedy ?? "")
            }
            WarningLines(key.warnings)
            RuleRows(holder: key, model: model, editing: $editing)
            HStack {
                Button("Add rule…") { editing = model.addEdit(to: key) }
                Button("Key's own gate…") {
                    let own = key.policy?.own
                    editing = RuleEdit(kind: .keyGate, draft: RuleDraft(apps: [], scope: own?.scope ?? "use",
                                                                        gate: own?.gate ?? "login", expire: own?.expire ?? "")) {
                        _ = await model.setKeyGate(of: key, scope: $0.scope, gate: $0.gate, expire: $0.expire)
                    }
                }
                Button("Copy public key") {
                    Task {
                        if let pub = await model.publicKey(key) {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(pub, forType: .string)
                        }
                    }
                }
                Button("Delete…", role: .destructive) { confirmDelete = key }
            }
        }
    }
}

struct NewKeySheet: View {
    let model: KeysModel
    @Environment(\.dismiss) var dismiss
    @State private var name = ""
    @State private var alwaysAsk = false
    @State private var onlyWhenUnlocked = false

    var body: some View {
        SheetForm(title: "New SSH key", width: 480) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Name").gridColumnAlignment(.trailing)
                    TextField("", text: $name, prompt: Text("github"))
                }
            }
            HelpToggle(isOn: $alwaysAsk, label: Presentation.alwaysAskLabel, help: Presentation.alwaysAskHelp)
            // Forced on, and disabled, while "always ask" is on.
            HelpToggle(isOn: $onlyWhenUnlocked, label: Presentation.onlyWhenUnlockedLabel,
                       help: alwaysAsk ? Presentation.onlyWhenUnlockedForced : Presentation.onlyWhenUnlockedHelp, forced: alwaysAsk)
            plain(Presentation.newKeyHelp(alwaysAsk: alwaysAsk)).sheetHelp()
        } footer: {
            Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
            Button("Create") {
                Task { await model.create(name: name, alwaysAsk: alwaysAsk, onlyWhenUnlocked: alwaysAsk || onlyWhenUnlocked); dismiss() }
            }
                .keyboardShortcut(.defaultAction)
                .disabled(name.isEmpty)
        }
    }
}
