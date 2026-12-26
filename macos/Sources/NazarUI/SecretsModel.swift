import Foundation

/// The Secrets tab (spec 6.1, Milestone 11): each secret's state, delivery,
/// rules and warnings (`nazar secret list`) and its recent audit lines
/// (`nazar log --target secret:NAME`); add, delete, add / edit / remove
/// rules. Every read and change is a CLI command (UIAction). It never holds
/// a value: add takes a CLIInput, which goes to `nazar secret add`'s stdin
/// and is wiped when that run ends.
@MainActor
public final class SecretsModel: ObservableObject, RuleEditing, TargetLogging {
    public typealias Holder = Secret
    public let client: CLIClient
    public let changes: ChangeRunner
    @Published public private(set) var secrets: [Secret] = []
    @Published public private(set) var error: String?
    /// The secret's page's recent audit lines (shared with the Kubernetes tab).
    public let activityLog: TargetActivity
    public static let targetPrefix = "secret:"

    public init(client: CLIClient, changes: ChangeRunner) {
        self.client = client
        self.changes = changes
        activityLog = TargetActivity(client: client)
    }

    public func refresh() async {
        let (l, why) = await client.read(.listSecrets, Kind.secretList, as: SecretList.self, orElse: "could not read the secrets")
        if let l { secrets = l.items }
        error = why
    }

    /// The secret named name when it has no rule (blocked for every app):
    /// after an Add from the window the tab opens its rule sheet.
    public func ruleless(_ name: String) -> Secret? {
        secrets.first { $0.name == name && ($0.policy?.rules.isEmpty ?? true) }
    }

    /// `nazar secret add NAME` with value on its stdin; value is wiped when
    /// this returns, whatever the outcome, and is never sent again.
    /// onlyWhenUnlocked adds --only-when-unlocked.
    @discardableResult
    public func add(name: String, value: CLIInput, onlyWhenUnlocked: Bool = false) async -> ChangeResult {
        await change(.addSecret(name: name, onlyWhenUnlocked: onlyWhenUnlocked), input: value, done: "Added \(name)")
    }

    @discardableResult
    public func delete(_ s: Secret) async -> ChangeResult {
        await change(.removeSecret(name: s.name), done: "Deleted \(s.name)")
    }
}
