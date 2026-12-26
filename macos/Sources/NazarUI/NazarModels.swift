import Foundation

/// The models one window shows, all over one CLIClient.
@MainActor
public final class NazarModels {
    public let client: CLIClient
    public let changes: ChangeRunner
    public let keys: KeysModel
    public let approvals: ApprovalsModel
    public let activity: ActivityModel
    public let apps: AppsModel
    public let secrets: SecretsModel
    public let k8s: K8sModel

    public init(runner: CLIRunner) {
        client = CLIClient(runner: runner)
        changes = ChangeRunner(client: client)
        keys = KeysModel(client: client, changes: changes)
        approvals = ApprovalsModel(client: client, changes: changes)
        activity = ActivityModel(client: client)
        apps = AppsModel(client: client, changes: changes)
        secrets = SecretsModel(client: client, changes: changes)
        k8s = K8sModel(client: client, changes: changes)
    }

    /// The live streams run only while the window is open (spec 6.1,
    /// Milestone 6): the approvals stream (`nazar status --follow`) starts
    /// when it opens and follows the agent across restarts (it reconnects
    /// every few seconds) until it closes. The Activity tab's
    /// `nazar log --follow` runs while that tab is shown.
    public static let reconnectAfter: TimeInterval = 5

    public func windowOpened() {
        approvals.reconnectAfter = Self.reconnectAfter
        approvals.start()
    }

    /// Stops every stream and keeps them stopped: no CLI child outlives the
    /// window (or the app: Nazar UI quits when its window closes).
    public func stopAll() {
        approvals.reconnectAfter = nil
        approvals.stop()
        activity.stop()
    }
}
