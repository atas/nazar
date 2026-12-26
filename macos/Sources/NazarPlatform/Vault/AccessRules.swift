import Foundation
import Security

/// The pure rules that judge a keychain item's access list for
/// `KeychainVault.checkAccess`: no keychain and no item, so hostile shapes
/// are checked with made-up entries.
enum AccessRules {
    /// ACL entries securityd adds and maintains itself on every item in a
    /// keychain under `Library/Keychains` (so on the login keychain, not on a
    /// temporary one elsewhere): Integrity (a hash over the item's
    /// attributes; a client cannot supply one) and PartitionID (which
    /// code-signing partitions may use the item without a dialog; securityd
    /// always appends one naming the creator's own partition). Neither grants
    /// an application anything, and both read back as "any application", so
    /// `checkAccess` skips entries that carry only these. Seen once by hand on
    /// macOS 27 on a keychain under a temporary `Library/Keychains` folder;
    /// automation never creates one there (AGENTS.md, hard rules), so the
    /// skip is unit-tested on made-up entries (`classify`, the in-memory
    /// store) and the real placement is left to a check by hand.
    static let managedAuthorizations: Set<String> = [kSecACLAuthorizationIntegrity as String,
                                                     kSecACLAuthorizationPartitionID as String]

    /// True for an entry securityd manages: EVERY authorization it carries is
    /// one of `managedAuthorizations` (and it carries at least one). An entry
    /// mixing `PartitionID` with `Decrypt` or `Encrypt` (which any process can
    /// plant with `SecACLUpdateAuthorizations`) is not managed: it grants that
    /// access, and is judged like any other entry.
    static func isManaged(_ auths: [String]) -> Bool {
        !auths.isEmpty && auths.allSatisfy(managedAuthorizations.contains)
    }

    /// What `checkAccess` decides about one ACL entry.
    enum Verdict: Equatable {
        /// securityd's own Integrity / PartitionID entry: ignored.
        case managed
        /// The shape this vault creates.
        case trusted
        /// Not Nazar's shape; the reason, as `checkAccess` reports it.
        case refused(String)
    }

    /// True for the ChangeACL entry as SecAccessCreate makes it and as the
    /// vault's own items read back: exactly [ChangeACL] and nothing else
    /// (checked in memory: `["ACLAuthorizationChangeACL"]` with
    /// no applications). An entry that carries ChangeACL NEXT TO another
    /// authorization is not that entry: it is a grant of the other
    /// authorization too, and is judged as one.
    static func isChangeACLOnly(_ auths: [String]) -> Bool {
        Set(auths) == [kSecACLAuthorizationChangeACL as String]
    }

    /// The per-entry rule of `checkAccess`, pure so hostile shapes can be
    /// checked with made-up inputs (no keychain, no item): `auths` is the
    /// entry's authorizations, `apps` the applications it trusts (nil = ANY
    /// application), `trusted` the vault's applications. A managed entry is
    /// skipped; an open entry is refused; the ChangeACL entry (exactly
    /// [ChangeACL], `isChangeACLOnly`) may trust any subset of `trusted` (an
    /// empty list means "ask the user", which this process never does);
    /// every other entry, INCLUDING one that bundles ChangeACL with another
    /// authorization, must trust exactly `trusted` (no extra, no missing, no
    /// duplicate). The subset rule is confined to the bare ChangeACL entry
    /// because `[ChangeACL, Decrypt]` with no applications is a Decrypt
    /// grant answered by a password prompt (a `KeychainPromptAclSubject`,
    /// the one subject the dialogs-off flag is not known to silence), not by
    /// this process; an earlier version let it through.
    static func classify(auths: [String], apps: [AppIdentity]?, trusted: Set<AppIdentity>) -> Verdict {
        if isManaged(auths) { return .managed }
        guard let apps else { return .refused("item is open to any application (\(auths))") }
        let ok: Bool
        if isChangeACLOnly(auths) {
            ok = apps.allSatisfy(trusted.contains)
        } else {
            ok = apps.count == trusted.count && Set(apps) == trusted
        }
        return ok ? .trusted : .refused("item trusts another application (\(auths))")
    }

    /// One ACL entry as `checkAccess` sees it: its authorizations and the
    /// applications it trusts (nil = ANY application).
    struct Entry: Equatable {
        var auths: [String]
        var apps: [AppIdentity]?
    }

    /// The whole-item rule of `checkAccess`, pure: the reason to refuse
    /// `entries`, or nil when they have the shape this vault creates. Every
    /// entry passes `classify`, and among the `.trusted` entries at least one
    /// carries Decrypt and at least one carries Encrypt, so the item's read
    /// and its in-place rewrite are both granted to exactly `trusted` (and
    /// not left to some other subject securityd may find, such as a
    /// password prompt). An item with no entries at all is refused.
    static func refusal(of entries: [Entry], trusted: Set<AppIdentity>) -> String? {
        var grantsDecrypt = false
        var grantsEncrypt = false
        for e in entries {
            switch classify(auths: e.auths, apps: e.apps, trusted: trusted) {
            case .managed: continue
            case .refused(let why): return why
            case .trusted:
                if e.auths.contains(kSecACLAuthorizationDecrypt as String) { grantsDecrypt = true }
                if e.auths.contains(kSecACLAuthorizationEncrypt as String) { grantsEncrypt = true }
            }
        }
        if !grantsDecrypt { return "item has no Decrypt entry trusting this program" }
        if !grantsEncrypt { return "item has no Encrypt entry trusting this program" }
        return nil
    }
}
