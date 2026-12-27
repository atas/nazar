import Foundation

/// What has rules of its own: an SSH key, a secret or a Kubernetes context.
public protocol RuleHolder {
    var name: String { get }
    var policy: SSHKeyRules? { get }
    /// Whose rules a rule command edits (`nazar ssh-key|secret|k8s rule …`).
    var ruleOwner: RuleOwner { get }
}

extension SSHKey: RuleHolder { public var ruleOwner: RuleOwner { .key(name) } }
extension Secret: RuleHolder { public var ruleOwner: RuleOwner { .secret(name) } }
extension K8sContext: RuleHolder { public var ruleOwner: RuleOwner { .k8s(name) } }

/// A tab's model that edits its holders' rules: one add, change and remove
/// for the three tabs. Every change is a CLI command (UIAction), and the
/// list is read again after it.
@MainActor
public protocol RuleEditing: AnyObject {
    associatedtype Holder: RuleHolder
    var changes: ChangeRunner { get }
    func refresh() async
}

extension RuleEditing {
    public var client: CLIClient { changes.client }

    /// The hash of the config the holder's rules were read from: an edit is
    /// refused if config.yaml changed since (`--if-hash`).
    func hash(_ h: Holder) -> String { h.policy?.configHash ?? "" }

    @discardableResult
    public func addRule(to h: Holder, _ rule: RuleDraft) async -> ChangeResult {
        await change(.addRule(h.ruleOwner, rule: rule, ifHash: hash(h)), done: "Rule added to \(h.name)")
    }

    @discardableResult
    public func updateRule(of h: Holder, index: Int, _ rule: RuleDraft) async -> ChangeResult {
        await change(.setRule(h.ruleOwner, index: index, rule: rule, ifHash: hash(h)), done: "Rule \(index) of \(h.name) changed")
    }

    @discardableResult
    public func removeRule(of h: Holder, index: Int) async -> ChangeResult {
        await change(.removeRule(h.ruleOwner, index: index, ifHash: hash(h)), done: "Rule \(index) of \(h.name) removed")
    }

    /// The rule sheet's edit that adds a rule to h. A holder whose rules
    /// name no receiver (a context) gets a sheet without that field.
    func addEdit(to h: Holder) -> RuleEdit {
        RuleEdit(kind: .add, draft: RuleDraft(apps: []), receivers: h.ruleOwner.receivers) { _ = await self.addRule(to: h, $0) }
    }

    /// The rule sheet's edit that changes rule r of h.
    func changeEdit(of h: Holder, _ r: RuleInfo) -> RuleEdit {
        RuleEdit(kind: .change(r.index), draft: RuleDraft(r), receivers: h.ruleOwner.receivers) {
            _ = await self.updateRule(of: h, index: r.index, $0)
        }
    }

    /// Runs one change (input is secret add's value) and reads the list again.
    func change(_ action: UIAction, input: CLIInput? = nil, done: String) async -> ChangeResult {
        let r = await changes.perform(action, input: input, done: done)
        await refresh()
        return r
    }
}
