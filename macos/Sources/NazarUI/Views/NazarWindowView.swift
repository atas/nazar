import AppKit
import SwiftUI

/// The Nazar window (spec 6.1): SSH keys, Secrets, Kubernetes, Approvals, Activity. Every
/// value it shows came from `nazar … --json`; every button runs a CLI
/// command (UIAction). Loosening changes go through `nazar config apply`
/// and its login gate, like anyone else's.
public struct NazarWindowView: View {
    let m: NazarModels
    @ObservedObject var changes: ChangeRunner
    @ObservedObject var approvals: ApprovalsModel
    @ObservedObject var apps: AppsModel

    public init(models: NazarModels) {
        m = models
        changes = models.changes
        approvals = models.approvals
        apps = models.apps
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            banners
            TabView {
                KeysTab(model: m.keys, namedApps: apps.names).tabItem { Text("SSH keys") }
                SecretsTab(model: m.secrets, namedApps: apps.names).tabItem { Text("Secrets") }
                K8sTab(model: m.k8s, namedApps: apps.names).tabItem { Text("Kubernetes") }
                ApprovalsTab(model: m.approvals).tabItem { Text("Approvals") }
                ActivityTab(model: m.activity).tabItem { Text("Activity") }
            }
            // The tab bar takes the window's first focus; no blue ring on it.
            .focusEffectDisabled()
            .padding()
        }
        .frame(minWidth: 760, minHeight: 480)
        .task {
            // Runs while the view is on screen (SwiftUI cancels it after).
            await refreshBanners()
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                if !Task.isCancelled { await approvals.refreshStaged() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            Task { await refreshBanners() }
        }
        .onChange(of: changes.last) { Task { await refreshBanners() } }
    }

    private func refreshBanners() async {
        await approvals.refreshStatus()
        await apps.refresh()
    }

    /// What needs the person, above every tab: a change waiting for the
    /// gate, vault items the agent runs without, apps whose rules match
    /// nothing, the client-side findings of `nazar status`, the result of
    /// the last change.
    @ViewBuilder var banners: some View {
        if changes.waitingForApproval {
            Banner(color: .orange) {
                Text("Needs approval: confirm with Touch ID, Apple Watch or your Mac password in the nazar prompt.")
            }
        }
        stagedBanner
        vaultBanner
        appsBanner
        setupBanner
        lastBanner
    }

    @ViewBuilder var stagedBanner: some View {
        if let staged = approvals.status?.staged {
            TitledBanner(color: .orange, title: Presentation.stagedTitle(staged)) {
                plain(Presentation.stagedAdvice)
                HStack {
                    Button("Approve…") { Task { await changes.approve() } }.disabled(changes.busy)
                    DisclosureGroup {
                        ForEach(Array(Presentation.stagedDetails(staged).enumerated()), id: \.offset) { _, c in
                            plain(c).font(.caption).textSelection(.enabled)
                        }
                    } label: { Text("Details") }
                }
            }
        }
    }

    @ViewBuilder var vaultBanner: some View {
        if let vault = approvals.status?.vault, !vault.isEmpty {
            TitledBanner(color: .red, title: Presentation.vaultTitle) {
                ForEach(Array(vault.enumerated()), id: \.offset) { _, v in plain(Presentation.vaultLine(v)) }
                DisclosureGroup {
                    ForEach(Array(vault.enumerated()), id: \.offset) { _, v in
                        plain(v.item + ": " + v.reason).font(.caption)
                        FixLine(v.remedy)
                    }
                } label: { Text("How to fix") }
            }
        }
    }

    @ViewBuilder var appsBanner: some View {
        if !apps.problems.isEmpty {
            TitledBanner(color: .orange, title: Presentation.appsTitle) {
                ForEach(apps.problems, id: \.id) { p in
                    HStack {
                        VStack(alignment: .leading) {
                            plain(p.id + ": " + p.reason)
                            if let f = p.fix { plain(f).font(.caption).textSelection(.enabled) }
                        }
                        Button("Trust…") {
                            Task { await apps.trust(p.id) }
                        }.disabled(changes.busy)
                    }
                }
            }
        }
    }

    @ViewBuilder var setupBanner: some View {
        if let setup = approvals.status?.setup, !setup.isEmpty {
            TitledBanner(color: .yellow, title: Presentation.setupTitle) {
                ForEach(Array(setup.enumerated()), id: \.offset) { _, p in
                    plain(p.message).font(.caption).textSelection(.enabled)
                }
            }
        }
    }

    @ViewBuilder var lastBanner: some View {
        if let last = changes.last {
            Banner(color: { if case .done = last { return .green }; return .yellow }()) { plain(last.text) }
        }
    }
}
