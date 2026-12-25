import SwiftUI

/// A page's audit lines of the last 24 hours (TargetActivity), newest
/// first: the Secrets and Kubernetes tabs' one log view.
struct RecentActivity: View {
    @ObservedObject var log: TargetActivity
    let target: String

    var body: some View {
        Divider()
        Text("Last 24 hours").bold()
        if let events = log.events(for: target) {
            if events.isEmpty { Text("Nothing in the log.").foregroundStyle(.secondary) }
            ForEach(Array(events.enumerated()), id: \.offset) { _, e in
                VStack(alignment: .leading) {
                    plain(Presentation.targetEvent(e))
                    plain(e.time.formatted()).font(.caption).foregroundStyle(.secondary)
                }
            }
        } else if let err = log.error {
            plain(err).font(.caption).foregroundStyle(.red)
        } else {
            Text("Reading the log…").foregroundStyle(.secondary)
        }
    }
}

// MARK: Approvals

struct ApprovalsTab: View {
    @ObservedObject var model: ApprovalsModel

    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                plain(Presentation.approvalsLine(model.count)).bold()
                Spacer()
                Button("Revoke all") { Task { await model.revokeAll() } }.disabled(model.count == 0)
                if !model.connected { Button("Reconnect") { model.start() } }
            }
            if let e = model.error { plain(e).foregroundStyle(.red) }
            List(model.approvals, id: \.identity) { a in
                HStack {
                    VStack(alignment: .leading) {
                        plain(a.target + " · rule " + a.rule + " · " + a.scope + " · for " + a.covers).bold()
                        plain(a.chain).font(.caption)
                        if let exp = a.expires { plain("until " + exp.formatted()).font(.caption) }
                    }
                    Spacer()
                    Button("Revoke") { Task { await model.revoke(a) } }
                }
            }
        }
    }
}

// MARK: Activity

struct ActivityTab: View {
    @ObservedObject var model: ActivityModel

    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                TextField("Filter (target, app, chain, reason)", text: $model.text)
                Picker("Decision", selection: $model.decision) {
                    Text("all").tag("")
                    ForEach(["allowed", "approved", "denied", "timeout", "blocked", "error"], id: \.self) { plain($0).tag($0) }
                }
                .frame(width: 200)
            }
            if let e = model.error { plain(e).foregroundStyle(.red) }
            List(Array(model.lines.enumerated()), id: \.offset) { _, l in
                VStack(alignment: .leading) {
                    plain(Presentation.activityLine(l))
                    plain(Presentation.activityTime(l)).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .task { await model.start() }
        .onDisappear { model.stop() }
    }
}
