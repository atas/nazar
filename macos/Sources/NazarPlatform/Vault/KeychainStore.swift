import Foundation
import Security

/// One Keychain Services call that failed: which one, and its status. Every
/// `KeychainStore` failure is one of these so `KeychainVault` can map the two
/// statuses securityd answers with dialogs off (`errSecAuthFailed`,
/// `errSecInteractionNotAllowed`) to the message `nazar status` shows.
struct KeychainCallFailed: Error, Equatable {
    /// The call, e.g. `SecKeychainItemCopyAccess`; for an ACL entry whose
    /// trusted application cannot be identified, the call and the entry's
    /// authorizations.
    var call: String
    var status: OSStatus

    /// Throws unless `st` is success.
    static func check(_ call: String, _ st: OSStatus) throws {
        guard st == errSecSuccess else { throw KeychainCallFailed(call: call, status: st) }
    }

    /// The object a call answered; throws unless `st` is success and there
    /// is one.
    static func check<T>(_ call: String, _ st: OSStatus, _ value: T?) throws -> T {
        guard st == errSecSuccess, let value else { throw KeychainCallFailed(call: call, status: st) }
        return value
    }
}

/// The Keychain Services calls `KeychainVault` makes, as one seam, so the
/// vault's rules (`checkAccess`, `refusal`, the status mapping) run unchanged
/// against an in-memory store in tests: hostile access lists, foreign code
/// identities, securityd's partition check, its managed entries and a locked
/// keychain are all behaviour a real keychain can only show by reaching
/// securityd, and in some of those cases SecurityAgent, which automation must
/// never do (AGENTS.md, hard rules; cross-process behaviour is checked by hand).
/// `SecKeychainStore` is the real one; the tests' `FakeKeychainStore` records
/// every call, which is how the suite proves `get` and `put` never touch a
/// value before the access list has passed.
///
/// Items are opaque handles (`AnyObject`): a `SecKeychainItem` for the real
/// store, so the vault reads the very item whose access list it checked, not
/// whatever a fresh query would match.
protocol KeychainStore: AnyObject {
    /// The item for `service`/`account`, or nil when there is none.
    func find(service: String, account: String) throws -> AnyObject?
    /// The item's access list, one `Entry` per ACL entry (`apps` nil = ANY
    /// application). Reads only the access list: no authorization is needed,
    /// so this never prompts; on a locked keychain it is the first call to
    /// fail (`errSecAuthFailed`, seen on macOS 27).
    func accessList(of item: AnyObject) throws -> [AccessRules.Entry]
    /// The item's value. Only ever called after `accessList` passed `refusal`.
    func content(of item: AnyObject) throws -> Data
    /// Replaces the item's value in place; the access list is untouched.
    func replaceContent(of item: AnyObject, with value: Data) throws
    /// Adds an item whose access list is the store's own shape: every entry
    /// except the bare ChangeACL entry trusts exactly the store's trusted
    /// applications; shaped BEFORE the add, the only place automation may
    /// shape an access list.
    func add(service: String, account: String, label: String, value: Data) throws
    /// Deletes the item (`errSecItemNotFound` when there is none). Consults no
    /// access list: deleting a record in a legacy keychain never does.
    func delete(service: String, account: String) throws
    /// The accounts of every item under `service` (attributes only, never a value).
    func accounts(service: String) throws -> [String]
}

/// The real store: one `SecKeychain`, one list of trusted applications. The
/// Keychain Services calls it makes are exactly these, and nothing else:
/// `SecItemCopyMatching` (a reference or attributes, never data),
/// `SecKeychainItemCopyAccess` + `SecAccessCopyACLList` +
/// `SecACLCopyAuthorizations` + `SecACLCopyContents` (reading an access
/// list), `SecKeychainItemCopyContent` and
/// `SecKeychainItemModifyAttributesAndData` (on an item the vault has
/// checked), `SecAccessCreate` + `SecACLSetContents` on an IN-MEMORY access
/// followed by `SecItemAdd` with it as `kSecAttrAccess`, and `SecItemDelete`.
/// Never `SecKeychainItemSetAccess`, `SecACL*` on a stored item's access,
/// `SecKeychainSetSettings`, `SecKeychainChangePassword` or `SecKeychainLock`:
/// changing a stored item's access list is confirmed by a prompt-only
/// ChangeACL entry that `SecKeychainSetUserInteractionAllowed(false)` does
/// NOT suppress (the SecurityAgent password dialog has been seen).
final class SecKeychainStore: KeychainStore, @unchecked Sendable {
    let keychain: SecKeychain
    let trusted: [SecTrustedApplication]

    init(keychain: SecKeychain, trusted: [SecTrustedApplication]) {
        self.keychain = keychain
        self.trusted = trusted
    }

    /// The class and service every query and the add start from.
    private static func base(service: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
    }

    private func query(service: String, account: String) -> [String: Any] {
        Self.base(service: service).merging([kSecAttrAccount as String: account, kSecMatchSearchList as String: [keychain]]) { $1 }
    }

    func find(service: String, account: String) throws -> AnyObject? {
        var q = query(service: service, account: account)
        q[kSecReturnRef as String] = true
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return nil }
        return try KeychainCallFailed.check("SecItemCopyMatching", st, out)
    }

    func accessList(of item: AnyObject) throws -> [AccessRules.Entry] {
        var copied: SecAccess?
        let st = SecKeychainItemCopyAccess(item as! SecKeychainItem, &copied)
        let access = try KeychainCallFailed.check("SecKeychainItemCopyAccess", st, copied)
        var entries: [AccessRules.Entry] = []
        for acl in try Self.acls(of: access) {
            let auths = SecACLCopyAuthorizations(acl) as? [String] ?? []
            if AccessRules.isManaged(auths) {
                // securityd's own Integrity / PartitionID entry: it grants no
                // application anything and reads back as "any application";
                // its contents are not consulted (and `classify` skips it).
                entries.append(AccessRules.Entry(auths: auths, apps: nil))
                continue
            }
            do {
                let apps = try Self.contents(of: acl).apps
                entries.append(AccessRules.Entry(auths: auths, apps: try apps?.map { try AppIdentity($0) }))
            } catch let f as KeychainCallFailed {
                // An entry that cannot be read, or whose application cannot
                // be identified, is reported with its authorizations, never
                // guessed at: the vault fails closed.
                throw KeychainCallFailed(call: "\(f.call) (\(auths))", status: f.status)
            }
        }
        return entries
    }

    /// The ACL entries of an access (`SecAccessCopyACLList`).
    private static func acls(of access: SecAccess) throws -> [SecACL] {
        var acls: CFArray?
        let st = SecAccessCopyACLList(access, &acls)
        return try KeychainCallFailed.check("SecAccessCopyACLList", st, acls as? [SecACL])
    }

    /// What one ACL entry holds (`SecACLCopyContents`): the applications it
    /// trusts (nil = ANY application), its description and its prompt.
    private static func contents(of acl: SecACL) throws
        -> (apps: [SecTrustedApplication]?, description: CFString?, prompt: SecKeychainPromptSelector) {
        var apps: CFArray?
        var desc: CFString?
        var prompt = SecKeychainPromptSelector()
        try KeychainCallFailed.check("SecACLCopyContents", SecACLCopyContents(acl, &apps, &desc, &prompt))
        return (apps as? [SecTrustedApplication], desc, prompt)
    }

    func content(of item: AnyObject) throws -> Data {
        var length: UInt32 = 0
        var bytes: UnsafeMutableRawPointer?
        try KeychainCallFailed.check("SecKeychainItemCopyContent",
                                     SecKeychainItemCopyContent(item as! SecKeychainItem, nil, nil, &length, &bytes))
        defer { SecKeychainItemFreeContent(nil, bytes) }
        guard let bytes, length > 0 else { return Data() }
        return Data(bytes: bytes, count: Int(length))
    }

    func replaceContent(of item: AnyObject, with value: Data) throws {
        let st = value.withUnsafeBytes { buf in
            SecKeychainItemModifyAttributesAndData(item as! SecKeychainItem, nil, UInt32(buf.count), buf.baseAddress)
        }
        try KeychainCallFailed.check("SecKeychainItemModifyAttributesAndData", st)
    }

    func add(service: String, account: String, label: String, value: Data) throws {
        let add = Self.base(service: service).merging([
            kSecAttrAccount as String: account, kSecUseKeychain as String: keychain, kSecValueData as String: value,
            kSecAttrAccess as String: try access(label), kSecAttrLabel as String: label]) { $1 }
        try KeychainCallFailed.check("SecItemAdd", SecItemAdd(add as CFDictionary, nil))
    }

    func delete(service: String, account: String) throws {
        try KeychainCallFailed.check("SecItemDelete", SecItemDelete(query(service: service, account: account) as CFDictionary))
    }

    func accounts(service: String) throws -> [String] {
        let q = Self.base(service: service).merging([
            kSecMatchSearchList as String: [keychain], kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll, kSecAttrSynchronizable as String: kSecAttrSynchronizableAny]) { $1 }
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        if st == errSecItemNotFound { return [] }
        let items = try KeychainCallFailed.check("SecItemCopyMatching", st, out as? [[String: Any]])
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// The access list for a new item, shaped in memory: every ACL entry
    /// except the bare ChangeACL entry trusts exactly `trusted`
    /// (`SecAccessCreate` leaves Encrypt open to ANY application, which would
    /// let any process rewrite the value). The ChangeACL entry stays as
    /// `SecAccessCreate` makes it: a prompt-only owner entry (no applications),
    /// which this process never answers, see `AccessRules.classify`.
    func access(_ label: String) throws -> SecAccess {
        var created: SecAccess?
        let st = SecAccessCreate(label as CFString, trusted as CFArray, &created)
        let access = try KeychainCallFailed.check("SecAccessCreate", st, created)
        for acl in try Self.acls(of: access) {
            let auths = SecACLCopyAuthorizations(acl) as? [String] ?? []
            if auths.contains(kSecACLAuthorizationChangeACL as String) { continue }
            let (_, desc, prompt) = try Self.contents(of: acl)
            try KeychainCallFailed.check("SecACLSetContents",
                                         SecACLSetContents(acl, trusted as CFArray, desc ?? ("nazar" as CFString), prompt))
        }
        return access
    }
}

/// What identifies a trusted application in an access list: the code
/// requirement securityd matches the client against, and nothing else
/// (spec 4, Milestone 6: identity is the signature, not the place). The
/// recorded path (SecTrustedApplicationCopyData; a NUL-terminated path) is
/// kept for messages only and never compared: Homebrew installs every
/// version of the agent into a new folder and a move must not orphan the
/// keys, so one requirement under two paths is ONE program; and the path
/// is forgeable anyway (SecTrustedApplicationCreateFromRequirement puts any
/// requirement under any path), so one path under two requirements is TWO
/// programs. `==` and `hash(into:)` therefore look at `requirement` only.
/// SecTrustedApplicationCopyRequirement is Security.framework SPI
/// (SecTrustedApplicationPriv.h, exported by Security.tbd); it is resolved
/// with dlsym so the build has no private header, and a system without it
/// fails closed (the vault cannot be constructed).
struct AppIdentity: Hashable {
    /// Where the entry says the application was; for messages only.
    let path: Data
    let requirement: Data

    static func == (a: AppIdentity, b: AppIdentity) -> Bool { a.requirement == b.requirement }
    func hash(into h: inout Hasher) { h.combine(requirement) }

    private typealias CopyRequirementFn = @convention(c) (SecTrustedApplication,
                                                          UnsafeMutablePointer<Unmanaged<SecRequirement>?>) -> OSStatus
    private static let copyRequirement: CopyRequirementFn? = {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2) /* RTLD_DEFAULT */,
                              "SecTrustedApplicationCopyRequirement") else { return nil }
        return unsafeBitCast(sym, to: CopyRequirementFn.self)
    }()

    /// A made-up identity (tests of `classify` and the in-memory store).
    init(path: Data, requirement: Data) {
        self.path = path
        self.requirement = requirement
    }

    /// Throws `KeychainCallFailed`.
    init(_ app: SecTrustedApplication) throws {
        var d: CFData?
        let st = SecTrustedApplicationCopyData(app, &d)
        path = try KeychainCallFailed.check("SecTrustedApplicationCopyData", st, d) as Data
        guard let copy = Self.copyRequirement else {
            throw KeychainCallFailed(call: "SecTrustedApplicationCopyRequirement (not available)", status: errSecUnimplemented)
        }
        var out: Unmanaged<SecRequirement>?
        let rst = copy(app, &out)
        let req = try KeychainCallFailed.check("SecTrustedApplicationCopyRequirement", rst, out).takeRetainedValue()
        var rd: CFData?
        let dst = SecRequirementCopyData(req, [], &rd)
        guard dst == errSecSuccess, let rd, (rd as Data).count > 0 else {
            throw KeychainCallFailed(call: "SecRequirementCopyData", status: dst == errSecSuccess ? errSecDecode : dst)
        }
        requirement = rd as Data
    }
}
