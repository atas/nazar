import SwiftUI

/// What the rule sheet edits: a new rule, an existing one, or the key's
/// own gate (the sheet's layout), and how to save it (the page's model:
/// the sheet itself knows none).
struct RuleEdit: Identifiable {
    enum Kind { case add, change(Int), keyGate }
    let id = UUID()
    let kind: Kind
    var draft: RuleDraft
    /// Whether the sheet offers a receiver (to:). A context's rules take none.
    var receivers = true
    let save: @MainActor (RuleDraft) async -> Void
}

/// A key's, a secret's or a context's rules: each with Edit… (only when the
/// sheet writes it back unchanged) and Remove, then what everyone
/// else gets. One view for the three tabs.
struct RuleRows<Model: RuleEditing>: View {
    let holder: Model.Holder
    let model: Model
    @Binding var editing: RuleEdit?

    var body: some View {
        if let policy = holder.policy { rows(policy) }
    }

    @ViewBuilder func rows(_ policy: SSHKeyRules) -> some View {
        if policy.staged { Text("These rules are a staged change, not in force until approved.").foregroundStyle(.orange) }
        ForEach(policy.rules, id: \.index) { r in
            let canEdit = Presentation.editable(r)
            HStack {
                plain("\(r.index). " + Presentation.rule(r)).layoutPriority(1)
                Spacer()
                Button("Edit…") {
                    guard canEdit else { return }
                    editing = model.changeEdit(of: holder, r)
                }
                .disabled(!canEdit)
                .fixedSize()
                Button("Remove") { Task { await model.removeRule(of: holder, index: r.index) } }
                    .fixedSize()
            }
            if !canEdit {
                plain("edit this rule in config.yaml or with nazar \(holder.ruleOwner.command) rule set").font(.caption).foregroundStyle(.secondary)
            }
        }
        plain(Presentation.others(policy)).foregroundStyle(.secondary)
    }
}

struct RuleSheet: View {
    let edit: RuleEdit
    let namedApps: [String]
    @Environment(\.dismiss) var dismiss
    @State private var appsField = ""
    @State private var toField = ""
    @State private var scope = "session"
    @State private var gate = "login"
    @State private var expire = ""

    var isKeyGate: Bool { if case .keyGate = edit.kind { return true }; return false }

    /// block and none ignore scope and expire, so the sheet hides them.
    var prompts: Bool { gate == "login" || gate == "dialog" }

    var body: some View {
        SheetForm(title: isKeyGate ? "Default for callers no rule matches" : "Who may use it, and how they are asked.", width: 560) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                if !isKeyGate { appsRow }
                if !isKeyGate && edit.receivers { receiverRow }
                gateRow
                if prompts { promptRows }
            }
            Text("A change that loosens access asks for Touch ID, Apple Watch or your password before it takes effect.")
                .font(.caption).foregroundStyle(.secondary)
        } footer: {
            Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
            Button("Save") { Task { await save(); dismiss() } }
                .keyboardShortcut(.defaultAction)
                .disabled(!isKeyGate && Presentation.refs(appsField).isEmpty)
        }
        .onAppear {
            appsField = edit.draft.apps.joined(separator: ", ")
            toField = edit.draft.to.joined(separator: ", ")
            (scope, gate, expire) = (edit.draft.scope, edit.draft.gate, edit.draft.expire)
        }
    }

    var appsRow: some View {
        GridRow {
            Text("Apps").gridColumnAlignment(.trailing)
            VStack(alignment: .leading, spacing: 4) {
                TextField("", text: $appsField, prompt: Text("app:com.googlecode.iterm2"))
                Text("app:<bundle-id>, signed:<team>[:<id>], path:<path>, any or unknown; separate several with commas")
                    .sheetHelp()
                if !namedApps.isEmpty {
                    plain("Named in config.yaml: " + namedApps.joined(separator: ", "))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    var receiverRow: some View {
        GridRow {
            Text("Receiver")
            VStack(alignment: .leading, spacing: 4) {
                TextField("", text: $toField, prompt: Text("optional"))
                Text("Only when the result goes to this program (to:)").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    var gateRow: some View {
        GridRow {
            Text("Gate")
            Picker("", selection: $gate) {
                ForEach(isKeyGate ? Presentation.keyGates : Presentation.gates, id: \.self) { plain($0) }
            }
            .labelsHidden().fixedSize()
        }
    }

    /// Scope and expiry: only for a gate that prompts.
    @ViewBuilder var promptRows: some View {
        GridRow {
            Text("Scope")
            VStack(alignment: .leading, spacing: 4) {
                Picker("", selection: $scope) { ForEach(Presentation.scopes, id: \.self) { plain($0) } }
                    .labelsHidden().fixedSize()
                plain(Presentation.scopeHelp(scope)).font(.caption).foregroundStyle(.secondary)
            }
        }
        GridRow {
            Text("Expires")
            VStack(alignment: .leading, spacing: 4) {
                TextField("", text: $expire, prompt: Text("never"))
                Text("e.g. 8h or 7d").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    func save() async {
        let (scope, expire) = prompts ? (scope, expire) : ("use", "")
        // The key's own gate has no apps or receivers; a context's rule no
        // receivers (the program that runs the plugin is).
        let d = isKeyGate
            ? RuleDraft(apps: [], scope: scope, gate: gate, expire: expire)
            : RuleDraft(apps: Presentation.refs(appsField), to: edit.receivers ? Presentation.refs(toField) : [],
                        scope: scope, gate: gate, expire: expire)
        await edit.save(d)
    }
}
