// ArgPlatform.swift: C-ABI shim over CryptoKit Secure Enclave keys and the macOS Keychain, called
// from Rust (src/macos.rs), and over the pasteboard and session notifications (src/system.rs). Derived from the M0 spike (spikes/macos-se/swift/ArgSE.swift).
//
// The shim does no cryptography of its own: it forwards to CryptoKit or Security and copies bytes
// across the boundary.
//
// Conventions:
// - Return value: 0 on success, a negative code from the table below on failure. src/macos.rs maps
//   each code to a failure class of docs/spec/07-platform-keys.md section 3.18.
// - On failure a reason is stored per thread for diagnostics; arg_platform_last_error copies it.
// - Byte buffers are (pointer, length). Variable outputs are (pointer, capacity, *length); if the
//   capacity is too small the function returns argErrBuffer and still sets *length.
// - Secure Enclave keys are never stored in the keychain. A key exists only as its
//   dataRepresentation blob, which the Secure Enclave encrypted under a key that never leaves it
//   (07 section 3.1).
// - Every exported function runs its whole body inside `autoreleasepool`, drained before it
//   returns (07 section 3.1, last paragraph): the callers are Rust threads with no pool of their
//   own. Draining frees CryptoKit's objects but does not zero them.

import AppKit
import CoreGraphics
import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

// Return codes. Mirrored in src/macos.rs.
let argOK: Int32 = 0
let argErrArgument: Int32 = -1
let argErrBuffer: Int32 = -2
let argErrNoEnclave: Int32 = -3
let argErrCorrupt: Int32 = -4
let argErrTemporary: Int32 = -5
let argErrNotFound: Int32 = -6
let argErrDuplicate: Int32 = -7
let argErrRefused: Int32 = -8

private let lastErrorKey = "arg.platform.lastError"

private func setError(_ message: String) {
    Thread.current.threadDictionary[lastErrorKey] = message
}

private func clearError() {
    Thread.current.threadDictionary.removeObject(forKey: lastErrorKey)
}

/// Copies an input buffer into Data. A zero length is the empty input, whatever the pointer.
private func input(_ pointer: UnsafePointer<UInt8>?, _ length: Int) -> Data? {
    if length == 0 { return Data() }
    guard let pointer, length > 0 else { return nil }
    return Data(bytes: pointer, count: length)
}

/// Writes exactly `count` bytes to a fixed-size output buffer.
private func writeFixed(_ data: Data, _ out: UnsafeMutablePointer<UInt8>?, _ count: Int) -> Bool {
    guard let out, data.count == count else { return false }
    data.copyBytes(to: out, count: count)
    return true
}

/// Writes a variable-length result to (out, capacity, *length).
private func writeVariable(
    _ data: Data, _ out: UnsafeMutablePointer<UInt8>?, _ capacity: Int,
    _ length: UnsafeMutablePointer<Int>?
) -> Int32 {
    length?.pointee = data.count
    if data.count > capacity {
        setError("output buffer too small: need \(data.count), have \(capacity)")
        return argErrBuffer
    }
    if data.isEmpty { return argOK }
    guard let out else {
        setError("null output buffer")
        return argErrArgument
    }
    data.copyBytes(to: out, count: data.count)
    return argOK
}

/// Classifies a failure to load or use a key blob. Only CryptoTokenKit's "corrupted data" and
/// "object not found" prove that the key is gone (07 section 3.18, class "lost"); everything else,
/// including errSecInteractionNotAllowed while the session is locked, is temporary.
private func classify(_ error: Error, _ what: String) -> Int32 {
    let ns = error as NSError
    setError("\(what): \(ns.domain) \(ns.code): \(error)")
    // A failed Touch ID or password check is a refusal (07 section 3.5, Open, chip_hpke step 2);
    // a cancelled, unavailable or locked-out prompt is temporary (3.18).
    if ns.domain == LAError.errorDomain, ns.code == LAError.Code.authenticationFailed.rawValue {
        return argErrRefused
    }
    if ns.domain == TKError.errorDomain, ns.code == TKError.Code.authenticationFailed.rawValue {
        return argErrRefused
    }
    if ns.domain == TKError.errorDomain,
        ns.code == TKError.Code.corruptedData.rawValue
            || ns.code == TKError.Code.objectNotFound.rawValue
    {
        return argErrCorrupt
    }
    if error is CryptoKitError { return argErrCorrupt }
    return argErrTemporary
}

// MARK: - Secure Enclave

/// 1 if this Mac has a Secure Enclave that CryptoKit can use, else 0.
@_cdecl("arg_se_is_available")
public func arg_se_is_available() -> Int32 {
    return autoreleasepool { () -> Int32 in
        SecureEnclave.isAvailable ? 1 : 0
    }
}

/// Creates a Secure Enclave P-256 key, kind 0 = KeyAgreement (DK_enc), 1 = Signing (DK_sig), with
/// kSecAttrAccessibleWhenUnlockedThisDeviceOnly and [.privateKeyUsage]; kind 2 = KeyAgreement
/// behind user presence (LK, BK): [.privateKeyUsage, .biometryCurrentSet] when Touch ID is
/// enrolled, else [.privateKeyUsage, .userPresence] (07 section 3.1). Creating it shows no prompt;
/// every use does. Writes the dataRepresentation blob and the 65-byte x9.63 public key.
@_cdecl("arg_se_create_key")
public func arg_se_create_key(
    _ kind: Int32,
    _ blobOut: UnsafeMutablePointer<UInt8>?, _ blobCapacity: Int,
    _ blobLength: UnsafeMutablePointer<Int>?,
    _ publicOut: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard SecureEnclave.isAvailable else {
            setError("SecureEnclave.isAvailable is false")
            return argErrNoEnclave
        }
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if kind == 2 {
            let biometry = LAContext().canEvaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics, error: nil)
            flags.insert(biometry ? .biometryCurrentSet : .userPresence)
        }
        var cfError: Unmanaged<CFError>?
        guard
            let control = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError)
        else {
            let reason = cfError.map { String(describing: $0.takeRetainedValue()) } ?? "unknown"
            setError("SecAccessControlCreateWithFlags failed: \(reason)")
            return argErrTemporary
        }
        let blob: Data
        let publicKey: Data
        do {
            switch kind {
            case 0, 2:
                let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: control)
                blob = key.dataRepresentation
                publicKey = key.publicKey.x963Representation
            case 1:
                let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: control)
                blob = key.dataRepresentation
                publicKey = key.publicKey.x963Representation
            default:
                setError("unknown key kind \(kind)")
                return argErrArgument
            }
        } catch {
            setError("key creation failed: \(error)")
            return argErrTemporary
        }
        guard writeFixed(publicKey, publicOut, 65) else {
            setError("public key is \(publicKey.count) bytes, expected 65")
            return argErrTemporary
        }
        return writeVariable(blob, blobOut, blobCapacity, blobLength)
    }
}

/// ECDSA P-256 over SHA-256(message) in the Secure Enclave. Writes r || s (64 bytes, CryptoKit
/// rawRepresentation, S not normalized: the Rust side normalizes and verifies).
@_cdecl("arg_se_sign")
public func arg_se_sign(
    _ blobPointer: UnsafePointer<UInt8>?, _ blobLength: Int,
    _ messagePointer: UnsafePointer<UInt8>?, _ messageLength: Int,
    _ rawOut: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard SecureEnclave.isAvailable else {
            setError("SecureEnclave.isAvailable is false")
            return argErrNoEnclave
        }
        guard let blob = input(blobPointer, blobLength),
            let message = input(messagePointer, messageLength)
        else { return argErrArgument }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do { key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) } catch {
            return classify(error, "loading the signing key")
        }
        let signature: P256.Signing.ECDSASignature
        do { signature = try key.signature(for: message) } catch {
            return classify(error, "signing")
        }
        guard writeFixed(signature.rawRepresentation, rawOut, 64) else {
            setError("raw signature is \(signature.rawRepresentation.count) bytes, expected 64")
            return argErrTemporary
        }
        return argOK
    }
}

/// Raw ECDH: Z = x(sk_SE * peer), 32 bytes big-endian, no KDF (07 section 3.2.2). The Rust side
/// validated `peer` (00 section 3.4) before this call.
@_cdecl("arg_se_ecdh_z")
public func arg_se_ecdh_z(
    _ blobPointer: UnsafePointer<UInt8>?, _ blobLength: Int,
    _ peerPointer: UnsafePointer<UInt8>?, _ peerLength: Int,
    _ zOut: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard SecureEnclave.isAvailable else {
            setError("SecureEnclave.isAvailable is false")
            return argErrNoEnclave
        }
        guard let blob = input(blobPointer, blobLength),
            let peerBytes = input(peerPointer, peerLength),
            let zOut
        else { return argErrArgument }
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        do { key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob) } catch {
            return classify(error, "loading the key-agreement key")
        }
        let peer: P256.KeyAgreement.PublicKey
        do { peer = try P256.KeyAgreement.PublicKey(x963Representation: peerBytes) } catch {
            setError("peer public key rejected: \(error)")
            return argErrArgument
        }
        do {
            let shared = try key.sharedSecretFromKeyAgreement(with: peer)
            // Copy straight from CryptoKit's buffer into the caller's; no intermediate Data.
            let count = shared.withUnsafeBytes { raw -> Int in
                guard raw.count == 32, let base = raw.baseAddress else { return raw.count }
                zOut.update(from: base.assumingMemoryBound(to: UInt8.self), count: 32)
                return 32
            }
            guard count == 32 else {
                setError("shared secret is \(count) bytes, expected 32")
                return argErrTemporary
            }
        } catch {
            return classify(error, "key agreement")
        }
        return argOK
    }
}

// MARK: - Keychain (tier C, Macs without a Secure Enclave; 07 section 3.11)

// Items live in the file-based login keychain: kSecUseDataProtectionKeychain is not set, because
// the data-protection keychain needs an entitlement and a provisioning profile (07 section 6.4,
// question 12).
private let keychainService = "arg-device-keys"

private func keychainQuery(_ name: Data) -> [String: Any]? {
    guard let account = String(data: name, encoding: .utf8) else { return nil }
    return [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: keychainService,
        kSecAttrAccount as String: account,
    ]
}

private func keychainStatus(_ status: OSStatus, _ what: String) -> Int32 {
    switch status {
    case errSecSuccess: return argOK
    case errSecItemNotFound: return argErrNotFound
    case errSecDuplicateItem:
        setError("\(what): duplicate item")
        return argErrDuplicate
    default:
        let message = SecCopyErrorMessageString(status, nil) as String? ?? "unknown"
        setError("\(what): OSStatus \(status): \(message)")
        return argErrTemporary
    }
}

/// Stores a 32-byte secret as a new generic-password item named `name`.
@_cdecl("arg_kc_put")
public func arg_kc_put(
    _ namePointer: UnsafePointer<UInt8>?, _ nameLength: Int,
    _ secretPointer: UnsafePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let name = input(namePointer, nameLength), var query = keychainQuery(name),
            var secret = input(secretPointer, 32)
        else { return argErrArgument }
        defer { secret.resetBytes(in: 0..<secret.count) }
        query[kSecValueData as String] = secret
        return keychainStatus(SecItemAdd(query as CFDictionary, nil), "SecItemAdd")
    }
}

/// Reads the 32-byte secret named `name`. A missing item is argErrNotFound; an item of another
/// length is argErrCorrupt.
@_cdecl("arg_kc_get")
public func arg_kc_get(
    _ namePointer: UnsafePointer<UInt8>?, _ nameLength: Int,
    _ out: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let name = input(namePointer, nameLength), var query = keychainQuery(name), let out
        else { return argErrArgument }
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let code = keychainStatus(SecItemCopyMatching(query as CFDictionary, &result), "SecItemCopyMatching")
        guard code == argOK else { return code }
        guard var data = result as? Data else { return argErrTemporary }
        defer { data.resetBytes(in: 0..<data.count) }
        guard data.count == 32 else {
            setError("keychain item is \(data.count) bytes, expected 32")
            return argErrCorrupt
        }
        data.copyBytes(to: out, count: 32)
        return argOK
    }
}

/// Deletes the item named `name`. A missing item is success.
@_cdecl("arg_kc_delete")
public func arg_kc_delete(_ namePointer: UnsafePointer<UInt8>?, _ nameLength: Int) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let name = input(namePointer, nameLength), let query = keychainQuery(name)
        else { return argErrArgument }
        let code = keychainStatus(SecItemDelete(query as CFDictionary), "SecItemDelete")
        return code == argErrNotFound ? argOK : code
    }
}

// MARK: - Diagnostics

/// Copies the calling thread's last failure reason; returns its full length.
@_cdecl("arg_platform_last_error")
public func arg_platform_last_error(_ out: UnsafeMutablePointer<UInt8>?, _ capacity: Int) -> Int {
    return autoreleasepool { () -> Int in
        let message = (Thread.current.threadDictionary[lastErrorKey] as? String) ?? ""
        let bytes = Data(message.utf8)
        if let out, capacity > 0 {
            bytes.copyBytes(to: out, count: min(capacity, bytes.count))
        }
        return bytes.count
    }
}

// MARK: - Clipboard (docs/m1/DESIGN.md section 4.7)

// A copied secret is marked with the nspasteboard.org types that history managers and Universal
// Clipboard skip. The return value is the pasteboard's change count after the write, so Rust can
// later tell whether the clipboard still holds Arg's write without reading it (reading would raise
// the system's paste-privacy prompt). Swift copies the text into its own String, which cannot be
// zeroed; the pasteboard server holds another copy until the clear.

/// Writes UTF-8 `text` as a concealed, transient string. Returns the new change count, or -1.
@_cdecl("arg_pb_write_concealed")
public func arg_pb_write_concealed(_ text: UnsafePointer<UInt8>?, _ length: Int) -> Int64 {
    return autoreleasepool { () -> Int64 in
        guard let text, length >= 0,
            let string = String(bytes: UnsafeBufferPointer(start: text, count: length), encoding: .utf8)
        else { return -1 }
        let item = NSPasteboardItem()
        guard item.setString(string, forType: .string),
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")),
            item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        else { return -1 }
        let board = NSPasteboard.general
        board.clearContents()
        guard board.writeObjects([item]) else { return -1 }
        return Int64(board.changeCount)
    }
}

/// The general pasteboard's change count.
@_cdecl("arg_pb_change_count")
public func arg_pb_change_count() -> Int64 {
    return autoreleasepool { Int64(NSPasteboard.general.changeCount) }
}

/// Empties the general pasteboard.
@_cdecl("arg_pb_clear")
public func arg_pb_clear() {
    autoreleasepool { _ = NSPasteboard.general.clearContents() }
}

// MARK: - Lock events (docs/m1/DESIGN.md section 4.6)

/// Called with 1 (sleep), 2 (screen lock), 3 (user switch) or 4 (power off), on the thread that
/// posted the notification (the main thread).
public typealias ArgLockEventCallback = @convention(c) (Int32) -> Void

nonisolated(unsafe) private var lockEventCallback: ArgLockEventCallback?
nonisolated(unsafe) private var lockEventObservers: [NSObjectProtocol] = []

/// Hears the screen lock. The distributed center may keep a notification back from an app that is
/// not active, unless the subscription asks for it at once, and only this form of it can ask.
private final class ScreenLockObserver: NSObject, Sendable {
    static let shared = ScreenLockObserver()

    @objc func locked(_ notification: Notification) {
        lockEventCallback?(2)
    }
}

/// Subscribes to sleep, screen lock, user switch and power off. Call once, from the main thread;
/// the app's run loop delivers the notifications. Returns 0, or -1 if already started.
@_cdecl("arg_lock_events_start")
public func arg_lock_events_start(_ callback: ArgLockEventCallback?) -> Int32 {
    guard let callback, lockEventCallback == nil else { return -1 }
    lockEventCallback = callback
    let workspace = NSWorkspace.shared.notificationCenter
    let subscriptions: [(Notification.Name, Int32)] = [
        (NSWorkspace.willSleepNotification, 1),
        (NSWorkspace.sessionDidResignActiveNotification, 3),
        (NSWorkspace.willPowerOffNotification, 4),
    ]
    for (name, code) in subscriptions {
        let observer = workspace.addObserver(forName: name, object: nil, queue: nil) { _ in
            lockEventCallback?(code)
        }
        lockEventObservers.append(observer)
    }
    DistributedNotificationCenter.default().addObserver(
        ScreenLockObserver.shared, selector: #selector(ScreenLockObserver.locked),
        name: Notification.Name("com.apple.screenIsLocked"), object: nil,
        suspensionBehavior: .deliverImmediately)
    return 0
}

/// Seconds since the last key, click or movement in this login session, in any program, or a
/// negative number if the system does not say. This is a time only: it shows no input and needs
/// no permission. Another user's session does not count.
@_cdecl("arg_seconds_since_input")
public func arg_seconds_since_input() -> Double {
    return autoreleasepool { () -> Double in
        guard let anyInput = CGEventType(rawValue: ~0) else { return -1 }
        return CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyInput)
    }
}

nonisolated(unsafe) private var activity: NSObjectProtocol?

/// Asks the system not to slow this app down while none of its windows can be seen (App Nap), for
/// as long as it runs. The Mac still goes to sleep as usual.
@_cdecl("arg_stay_responsive")
public func arg_stay_responsive() {
    activity = ProcessInfo.processInfo.beginActivity(
        options: .userInitiatedAllowingIdleSystemSleep, reason: "Locks on time and answers browsers")
}

// MARK: - Which program is calling (docs/spec/08-extension.md section 3.2)

/// Whether the running program satisfies `requirement`, as the system checks it for a process,
/// not for a file that could be another one by now.
private func satisfies(_ code: SecCode, _ requirement: String) -> Bool {
    var r: SecRequirement?
    guard SecRequirementCreateWithString(requirement as CFString, [], &r) == errSecSuccess, let r
    else { return false }
    return SecCodeCheckValidity(code, [], r) == errSecSuccess
}

/// Names a running program by its code signature: team id, identifier, the signer's name and the
/// program's own name, in UTF-8, one per line. The team id is empty for Apple's own programs.
/// argErrCorrupt if it has no valid signature by Apple or under a certificate that Apple issued.
@_cdecl("arg_program_signature")
public func arg_program_signature(
    _ pid: Int32, _ out: UnsafeMutablePointer<UInt8>?, _ capacity: Int,
    _ length: UnsafeMutablePointer<Int>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        var guest: SecCode?
        let attributes = [kSecGuestAttributePid: pid] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
            let code = guest
        else {
            setError("no such process")
            return argErrNotFound
        }
        var file: SecStaticCode?
        var found: CFDictionary?
        guard SecCodeCopyStaticCode(code, [], &file) == errSecSuccess, let file,
            SecCodeCopySigningInformation(
                file, SecCSFlags(rawValue: kSecCSSigningInformation), &found) == errSecSuccess,
            let info = found as? [CFString: Any],
            let identifier = info[kSecCodeInfoIdentifier] as? String
        else {
            setError("not signed")
            return argErrCorrupt
        }
        let team = info[kSecCodeInfoTeamIdentifier] as? String ?? ""
        // Both go into the requirement below, so nothing but plain names.
        let plain = { (s: String) in
            s.unicodeScalars.allSatisfy {
                $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0)
                    || "-._".unicodeScalars.contains($0))
            }
        }
        guard !identifier.isEmpty, plain(identifier), plain(team) else {
            setError("an unusual name")
            return argErrCorrupt
        }
        // What was read above came from the file. This ties it to the program that runs.
        let requirement =
            team.isEmpty
            ? "anchor apple and identifier \"\(identifier)\""
            : "anchor apple generic and identifier \"\(identifier)\""
                + " and certificate leaf[subject.OU] = \"\(team)\""
        guard satisfies(code, requirement) else {
            setError("the signature is not valid, or not Apple's")
            return argErrCorrupt
        }
        var signer = "Apple"
        if !team.isEmpty {
            let chain = info[kSecCodeInfoCertificates] as? [SecCertificate]
            signer = chain?.first.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? team
            // "Developer ID Application: Example Inc. (ABCDE12345)"
            if let kind = signer.range(of: ": ") { signer.removeSubrange(..<kind.upperBound) }
            if signer.hasSuffix(" (\(team))") { signer.removeLast(team.count + 3) }
        }
        let plist = info[kSecCodeInfoPList] as? [String: Any]
        let name =
            plist?["CFBundleDisplayName"] as? String ?? plist?["CFBundleName"] as? String ?? ""
        let line = { (s: String) in
            s.components(separatedBy: .controlCharacters).joined(separator: " ")
        }
        let text = [team, identifier, line(signer), line(name)].joined(separator: "\n")
        return writeVariable(Data(text.utf8), out, capacity, length)
    }
}
