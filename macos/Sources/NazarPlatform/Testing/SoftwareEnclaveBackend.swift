import CryptoKit
import Foundation

/// Software P-256 keys (tests, seamed conformance). The blob is the raw
/// private scalar plus one byte recording the purpose.
public final class SoftwareEnclaveBackend: EnclaveBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var _creates: [Bool] = []
    private var _signCalls = 0
    private var _agreeCalls = 0
    private var _contexts: [AuthContext?] = []
    private var _locked = false
    private var _unlockedOnly = Set<Data>()

    public init() {}

    /// The userPresence of each create, in order (tests).
    public var creates: [Bool] {
        lock.withLock { _creates }
    }

    public var signCalls: Int {
        lock.withLock { _signCalls }
    }

    public var agreeCalls: Int {
        lock.withLock { _agreeCalls }
    }

    /// The contexts passed to sign/agree, in order (tests).
    public var contexts: [AuthContext?] {
        lock.withLock { _contexts }
    }

    public func create(purpose: KeyPurpose, userPresence: Bool, whileLocked: Bool) throws -> (blob: Data, publicKey: Data) {
        lock.withLock { _creates.append(userPresence) }
        // As on the chip: no when-unlocked key is made while locked.
        if !whileLocked && locked { throw PlatformError.locked }
        let blob: Data, pub: Data
        switch purpose {
        case .sign:
            let k = P256.Signing.PrivateKey()
            (blob, pub) = (k.rawRepresentation + [purpose.rawValue], k.publicKey.x963Representation)
        case .keyAgreement:
            let k = P256.KeyAgreement.PrivateKey()
            (blob, pub) = (k.rawRepresentation + [purpose.rawValue], k.publicKey.x963Representation)
        }
        if !whileLocked { lock.withLock { _ = _unlockedOnly.insert(blob) } }
        return (blob, pub)
    }

    /// Makes the software Mac locked or unlocked: while locked, a key
    /// without whileLocked can't be made or used (.locked), as on the chip.
    public var locked: Bool {
        get { lock.withLock { _locked } }
        set { lock.withLock { _locked = newValue } }
    }

    private func refuseWhileLocked(_ blob: Data) throws {
        lock.lock()
        defer { lock.unlock() }
        if _locked && _unlockedOnly.contains(blob) { throw PlatformError.locked }
    }

    public func isKey(_ blob: Data, purpose: KeyPurpose) -> Bool {
        blob.count == 33 && blob.last == purpose.rawValue
            && (try? P256.Signing.PrivateKey(rawRepresentation: blob.prefix(32))) != nil
    }

    public func sign(blob: Data, message: Data, context: AuthContext?) throws -> Data {
        lock.withLock {
            _signCalls += 1
            _contexts.append(context)
        }
        guard isKey(blob, purpose: .sign), let k = try? P256.Signing.PrivateKey(rawRepresentation: blob.prefix(32)) else {
            throw PlatformError.notFound
        }
        try refuseWhileLocked(blob)
        return try k.signature(for: message).derRepresentation
    }

    public func agree(blob: Data, peer: P256.KeyAgreement.PublicKey, context: AuthContext?) throws -> Data {
        lock.withLock {
            _agreeCalls += 1
            _contexts.append(context)
        }
        guard isKey(blob, purpose: .keyAgreement),
              let k = try? P256.KeyAgreement.PrivateKey(rawRepresentation: blob.prefix(32)) else {
            throw PlatformError.notFound
        }
        try refuseWhileLocked(blob)
        return try k.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Data($0) }
    }
}
