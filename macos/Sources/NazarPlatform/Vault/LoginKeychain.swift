import Foundation
import Security

/// Finding the login keychain: the one production vault
/// (`KeychainVault.login()`), opened by its canonical path.
extension KeychainVault {
    /// The user's login keychain, opened by its canonical path
    /// (`<home>/Library/Keychains/login.keychain-db`, home from the passwd
    /// entry, never $HOME). Fails closed when the user-domain default
    /// keychain is not that file: `security default-keychain -d user -s
    /// <file>` is a plain preference any process of the user can write, and
    /// a vault that silently followed it would put every new key handle into
    /// a keychain file whose password the attacker knows. Only nazar-agent
    /// calls this.
    public static func login(service: String = productionService) throws -> KeychainVault {
        try disableUserInteraction()
        var kc: SecKeychain?
        let st = SecKeychainCopyDomainDefault(.user, &kc)
        guard st == errSecSuccess, let kc else { throw PlatformError.failed("default keychain: \(st)") }
        return try login(service: service, home: try homeDirectory(), defaultKeychainPath: try path(of: kc),
                         open: openKeychain)
    }

    /// The seam behind `login(service:)`: `home` is the user's home directory,
    /// `defaultKeychainPath` the user-domain default keychain and `open` what
    /// opens the checked path (`openKeychain` in production). Tests pass a
    /// temporary home (with nothing inside it) and an `open` that records the
    /// path and hands back a plain `TemporaryKeychain`, so nothing under a
    /// `Library/Keychains` folder is ever created or opened by automation
    /// (AGENTS.md, hard rules) and the real login keychain is never touched.
    static func login(service: String, home: String, defaultKeychainPath: String,
                      open: (String) throws -> SecKeychain) throws -> KeychainVault {
        try disableUserInteraction()
        let path = try checkedLoginKeychainPath(home: home, defaultKeychainPath: defaultKeychainPath)
        return try KeychainVault(keychain: try open(path), service: service)
    }

    /// `SecKeychainOpen` of `path`.
    static func openKeychain(_ path: String) throws -> SecKeychain {
        var kc: SecKeychain?
        let st = SecKeychainOpen(path, &kc)
        guard st == errSecSuccess, let kc else { throw PlatformError.failed("login keychain \(path): \(st)") }
        return kc
    }

    /// Where the login keychain of `home` lives.
    static func loginKeychainPath(home: String) -> String {
        (home.hasSuffix("/") ? String(home.dropLast()) : home) + "/Library/Keychains/login.keychain-db"
    }

    /// The login keychain path for `home`, after checking that
    /// `defaultKeychainPath` is that file (symlinks resolved). Throws
    /// `.failed` otherwise; nothing is opened.
    static func checkedLoginKeychainPath(home: String, defaultKeychainPath: String) throws -> String {
        let login = loginKeychainPath(home: home)
        guard realPath(defaultKeychainPath) == realPath(login) else {
            throw PlatformError.failed("default keychain is not the login keychain: \(defaultKeychainPath) (expected \(login))")
        }
        return login
    }

    /// The home directory from the passwd entry of the real uid, never from
    /// $HOME (the environment is the caller's to set).
    static func homeDirectory() throws -> String {
        guard let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir, dir.pointee != 0 else {
            throw PlatformError.failed("no home directory for uid \(getuid())")
        }
        return String(cString: dir)
    }

    private static func path(of keychain: SecKeychain) throws -> String {
        var len = UInt32(PATH_MAX)
        var buf = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        let st = SecKeychainGetPath(keychain, &len, &buf)
        guard st == errSecSuccess else { throw PlatformError.failed("SecKeychainGetPath: \(st)") }
        return String(cString: buf)
    }

    /// `path` with `.`/`..` removed and symlinks resolved along its longest
    /// EXISTING prefix (`realpath(3)` of that prefix, so `/var` becomes
    /// `/private/var`), with the rest appended as given. `realpath` alone
    /// returns nothing for a path whose leaf does not exist, and Foundation's
    /// `resolvingSymlinksInPath` leaves such a path untouched; this resolves
    /// what can be resolved, so two spellings of one place compare equal
    /// whether or not the file is there yet. The relative `path` "" is "".
    static func realPath(_ path: String) -> String {
        guard !path.isEmpty else { return path }
        var url = URL(fileURLWithPath: path).standardizedFileURL
        var tail: [String] = []
        while true {
            if let r = realpath(url.path, nil) {
                defer { free(r) }
                var out = URL(fileURLWithPath: String(cString: r))
                for c in tail.reversed() { out.appendPathComponent(c) }
                return out.path
            }
            guard url.pathComponents.count > 1 else { return URL(fileURLWithPath: path).standardizedFileURL.path }
            tail.append(url.lastPathComponent)
            url.deleteLastPathComponent()
        }
    }
}
