// ArgSE.swift: C-ABI shim over CryptoKit Secure Enclave keys for the Arg M0 macOS spike.
// Throwaway spike code (docs/DECISIONS.md E-04).
//
// Every function here is exported with @_cdecl and called from Rust (src/se.rs). The shim does
// no cryptography of its own: it forwards to CryptoKit and copies bytes across the boundary.
//
// Conventions:
// - Return value: 0 on success, a negative code from the table below on failure.
// - On failure a human-readable reason is stored per thread; arg_se_last_error copies it out.
// - Byte buffers are (pointer, length). Output buffers are (pointer, capacity, *length). If the
//   capacity is too small the function returns ARG_E_BUFFER and still sets *length.
// - Keys are never stored in the keychain. A key exists only as its dataRepresentation blob,
//   which the Secure Enclave encrypted under a key that never leaves it.
// - interaction: 0 = no LAContext (CryptoKit default), 1 = LAContext with
//   interactionNotAllowed = true (fail instead of prompting), 2 = LAContext that may prompt.
// - Every exported function runs its whole body inside `autoreleasepool`, drained before it
//   returns. The callers are Rust threads (the CLI's main thread, test threads) that have no
//   pool of their own; without one, objects that CryptoKit, CryptoTokenKit and
//   LocalAuthentication autorelease (LAContext, NSXPCInterface, NSData, ...) pile up in the
//   thread's implicit pool until the thread exits, about 2.6 KB per SE operation (README,
//   finding 12). Draining frees those objects but does not zero them.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Return codes. Mirrored in src/se.rs.
let argOK: Int32 = 0
let argErrArgument: Int32 = -1
let argErrBuffer: Int32 = -2
let argErrUnavailable: Int32 = -3
let argErrKeyLoad: Int32 = -4
let argErrPublicKey: Int32 = -5
let argErrOperation: Int32 = -6
let argErrOpen: Int32 = -7
let argErrCreate: Int32 = -8

private let lastErrorKey = "arg.se.lastError"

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

/// Best-effort wipe of a Data value we own. Copies made inside CryptoKit or Foundation are out of
/// reach; this only clears our own buffer.
private func wipe(_ data: inout Data) {
    data.resetBytes(in: 0..<data.count)
}

/// 0: CryptoKit's default (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, no flags): no
///    prompt ever. 1: user presence (Touch ID or the login password) for every private-key use.
/// 2: Touch ID with the fingerprints enrolled when the key was created (`.biometryCurrentSet`)
///    for every private-key use; no password fallback; adding or removing a fingerprint
///    invalidates the key (Apple's documentation; not yet observed here, manual test A).
private func accessControl(_ access: Int32) -> SecAccessControl? {
    var error: Unmanaged<CFError>?
    let control: SecAccessControl?
    switch access {
    case 0:
        control = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [], &error)
    case 1:
        control = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence], &error)
    case 2:
        control = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &error)
    default:
        setError("unknown access-control value \(access)")
        return nil
    }
    if control == nil {
        let reason = error.map { String(describing: $0.takeRetainedValue()) } ?? "unknown"
        setError("SecAccessControlCreateWithFlags failed: \(reason)")
    }
    return control
}

private func context(_ interaction: Int32) -> LAContext? {
    switch interaction {
    case 1:
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    case 2:
        let context = LAContext()
        context.localizedReason = "use the Arg spike's test key"
        return context
    default:
        return nil
    }
}

private func loadKeyAgreement(_ blob: Data, _ interaction: Int32) throws
    -> SecureEnclave.P256.KeyAgreement.PrivateKey
{
    try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: blob, authenticationContext: context(interaction))
}

private func loadSigning(_ blob: Data, _ interaction: Int32) throws
    -> SecureEnclave.P256.Signing.PrivateKey
{
    try SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: blob, authenticationContext: context(interaction))
}

// MARK: - Availability

/// 1 if this Mac has a Secure Enclave that CryptoKit can use, else 0.
@_cdecl("arg_se_is_available")
public func arg_se_is_available() -> Int32 {
    return autoreleasepool { () -> Int32 in
        SecureEnclave.isAvailable ? 1 : 0
    }
}

/// 1 if CryptoKit HPKE exists on this OS (macOS 14+) and completes a software round trip with
/// the ARG-S1 suite DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + ChaCha20Poly1305: a fresh
/// software P256.KeyAgreement key, HPKE.Sender seals a fixed message, HPKE.Recipient opens it,
/// and the plaintext, the 65-byte enc and the 16-byte tag are as expected. Else 0, with the
/// reason in arg_se_last_error. This shows only that CryptoKit runs the suite; that it agrees
/// with RFC 9180 and the Rust `hpke` crate is shown by tests t1 and t2b, and the Secure Enclave
/// key is not used here.
@_cdecl("arg_se_hpke_available")
public func arg_se_hpke_available() -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard #available(macOS 14.0, *) else {
            setError("CryptoKit HPKE needs macOS 14")
            return 0
        }
        let suite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)
        let key = P256.KeyAgreement.PrivateKey()
        let info = Data("arg-spike/macos-se/hpke-self-test/info".utf8)
        let aad = Data("arg-spike/macos-se/hpke-self-test/aad".utf8)
        let message = Data("arg-spike/macos-se/hpke-self-test/plaintext".utf8)
        do {
            var sender = try HPKE.Sender(
                recipientKey: key.publicKey, ciphersuite: suite, info: info)
            let ct = try sender.seal(message, authenticating: aad)
            guard sender.encapsulatedKey.count == 65, ct.count == message.count + 16 else {
                setError(
                    "unexpected sizes: enc \(sender.encapsulatedKey.count), ct \(ct.count)")
                return 0
            }
            var recipient = try HPKE.Recipient(
                privateKey: key, ciphersuite: suite, info: info,
                encapsulatedKey: sender.encapsulatedKey)
            let opened = try recipient.open(ct, authenticating: aad)
            guard opened == message else {
                setError("HPKE round trip gave a different plaintext")
                return 0
            }
            return 1
        } catch {
            setError("HPKE round trip failed: \(error)")
            return 0
        }
    }
}

/// Copies the calling thread's last error message (UTF-8, no terminator). Returns its full length.
@_cdecl("arg_se_last_error")
public func arg_se_last_error(_ out: UnsafeMutablePointer<UInt8>?, _ capacity: Int) -> Int {
    return autoreleasepool { () -> Int in
        let message = (Thread.current.threadDictionary[lastErrorKey] as? String) ?? ""
        let bytes = Data(message.utf8)
        if let out, capacity > 0 {
            bytes.copyBytes(to: out, count: min(capacity, bytes.count))
        }
        return bytes.count
    }
}

// MARK: - Keys

/// Creates a Secure Enclave P-256 key. kind 0 = KeyAgreement, 1 = Signing. access: see
/// accessControl. Writes the dataRepresentation blob and the 65-byte x9.63 public key.
/// Creating a key has not prompted for access 0, 1 or 2 on this Mac (tests t0, t8).
@_cdecl("arg_se_create_key")
public func arg_se_create_key(
    _ kind: Int32, _ access: Int32,
    _ blobOut: UnsafeMutablePointer<UInt8>?, _ blobCapacity: Int,
    _ blobLength: UnsafeMutablePointer<Int>?,
    _ publicOut: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard SecureEnclave.isAvailable else {
            setError("SecureEnclave.isAvailable is false")
            return argErrUnavailable
        }
        guard let control = accessControl(access) else { return argErrArgument }
        let blob: Data
        let publicKey: Data
        do {
            switch kind {
            case 0:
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
            return argErrCreate
        }
        guard writeFixed(publicKey, publicOut, 65) else {
            setError("public key is \(publicKey.count) bytes, expected 65")
            return argErrOperation
        }
        return writeVariable(blob, blobOut, blobCapacity, blobLength)
    }
}

/// Loads a blob into the Secure Enclave and returns its 65-byte public key. Fails for a
/// malformed blob (t9). A modified blob still loads and reports whatever public key it carries
/// (t5, t5b); whether a blob from another SE loads is manual test B. Only a private-key
/// operation checks the blob.
@_cdecl("arg_se_public_key")
public func arg_se_public_key(
    _ kind: Int32, _ blobPointer: UnsafePointer<UInt8>?, _ blobLength: Int,
    _ interaction: Int32, _ publicOut: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let blob = input(blobPointer, blobLength) else { return argErrArgument }
        let publicKey: Data
        do {
            switch kind {
            case 0:
                publicKey = try loadKeyAgreement(blob, interaction).publicKey.x963Representation
            case 1:
                publicKey = try loadSigning(blob, interaction).publicKey.x963Representation
            default:
                setError("unknown key kind \(kind)")
                return argErrArgument
            }
        } catch {
            setError("loading the key blob failed: \(error)")
            return argErrKeyLoad
        }
        guard writeFixed(publicKey, publicOut, 65) else {
            setError("public key is \(publicKey.count) bytes, expected 65")
            return argErrOperation
        }
        return argOK
    }
}

// MARK: - Key agreement

/// Raw ECDH: Z = x(sk_SE * peer), 32 bytes, no KDF. `peer` is passed to CryptoKit as an x9.63
/// representation of whatever length the caller gives (so tests can probe what CryptoKit accepts).
@_cdecl("arg_se_ecdh_z")
public func arg_se_ecdh_z(
    _ blobPointer: UnsafePointer<UInt8>?, _ blobLength: Int,
    _ peerPointer: UnsafePointer<UInt8>?, _ peerLength: Int,
    _ interaction: Int32, _ zOut: UnsafeMutablePointer<UInt8>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let blob = input(blobPointer, blobLength),
            let peerBytes = input(peerPointer, peerLength),
            let zOut
        else { return argErrArgument }
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        do { key = try loadKeyAgreement(blob, interaction) } catch {
            setError("loading the key blob failed: \(error)")
            return argErrKeyLoad
        }
        let peer: P256.KeyAgreement.PublicKey
        do { peer = try P256.KeyAgreement.PublicKey(x963Representation: peerBytes) } catch {
            setError("peer public key rejected: \(error)")
            return argErrPublicKey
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
                return argErrOperation
            }
        } catch {
            setError("sharedSecretFromKeyAgreement failed: \(error)")
            return argErrOperation
        }
        return argOK
    }
}

// MARK: - Signing

/// ECDSA P-256 over SHA-256(message), computed in the Secure Enclave. Writes r||s (64 bytes,
/// CryptoKit rawRepresentation, S not normalized) and the DER form.
@_cdecl("arg_se_sign")
public func arg_se_sign(
    _ blobPointer: UnsafePointer<UInt8>?, _ blobLength: Int,
    _ messagePointer: UnsafePointer<UInt8>?, _ messageLength: Int,
    _ interaction: Int32,
    _ rawOut: UnsafeMutablePointer<UInt8>?,
    _ derOut: UnsafeMutablePointer<UInt8>?, _ derCapacity: Int,
    _ derLength: UnsafeMutablePointer<Int>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let blob = input(blobPointer, blobLength),
            let message = input(messagePointer, messageLength)
        else { return argErrArgument }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do { key = try loadSigning(blob, interaction) } catch {
            setError("loading the key blob failed: \(error)")
            return argErrKeyLoad
        }
        let signature: P256.Signing.ECDSASignature
        do { signature = try key.signature(for: message) } catch {
            setError("signature failed: \(error)")
            return argErrOperation
        }
        guard writeFixed(signature.rawRepresentation, rawOut, 64) else {
            setError("raw signature is \(signature.rawRepresentation.count) bytes, expected 64")
            return argErrOperation
        }
        return writeVariable(signature.derRepresentation, derOut, derCapacity, derLength)
    }
}

// MARK: - HPKE

/// HPKE single-shot open (base mode, ARG-S1 suite) with CryptoKit's HPKE.Recipient and the
/// Secure Enclave key. `enc` is passed through unchanged, whatever its length.
@_cdecl("arg_se_hpke_open")
public func arg_se_hpke_open(
    _ blobPointer: UnsafePointer<UInt8>?, _ blobLength: Int,
    _ encPointer: UnsafePointer<UInt8>?, _ encLength: Int,
    _ infoPointer: UnsafePointer<UInt8>?, _ infoLength: Int,
    _ aadPointer: UnsafePointer<UInt8>?, _ aadLength: Int,
    _ ctPointer: UnsafePointer<UInt8>?, _ ctLength: Int,
    _ interaction: Int32,
    _ ptOut: UnsafeMutablePointer<UInt8>?, _ ptCapacity: Int,
    _ ptLength: UnsafeMutablePointer<Int>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard #available(macOS 14.0, *) else {
            setError("CryptoKit HPKE needs macOS 14")
            return argErrUnavailable
        }
        guard let blob = input(blobPointer, blobLength), let enc = input(encPointer, encLength),
            let info = input(infoPointer, infoLength), let aad = input(aadPointer, aadLength),
            let ct = input(ctPointer, ctLength)
        else { return argErrArgument }
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        do { key = try loadKeyAgreement(blob, interaction) } catch {
            setError("loading the key blob failed: \(error)")
            return argErrKeyLoad
        }
        let suite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)
        var recipient: HPKE.Recipient
        do {
            // Decapsulation, including the Secure Enclave ECDH, happens here.
            recipient = try HPKE.Recipient(
                privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: enc)
        } catch {
            setError("HPKE.Recipient setup failed: \(error)")
            return argErrOperation
        }
        var plaintext: Data
        do { plaintext = try recipient.open(ct, authenticating: aad) } catch {
            setError("HPKE open failed: \(error)")
            return argErrOpen
        }
        let status = writeVariable(plaintext, ptOut, ptCapacity, ptLength)
        wipe(&plaintext)
        return status
    }
}

/// Interop data point only: CryptoKit's HPKE.Sender (software) seals to a P-256 public key with
/// the ARG-S1 suite. Writes the 65-byte enc and the ciphertext.
@_cdecl("arg_sw_hpke_seal")
public func arg_sw_hpke_seal(
    _ pkPointer: UnsafePointer<UInt8>?, _ pkLength: Int,
    _ infoPointer: UnsafePointer<UInt8>?, _ infoLength: Int,
    _ aadPointer: UnsafePointer<UInt8>?, _ aadLength: Int,
    _ ptPointer: UnsafePointer<UInt8>?, _ ptLength: Int,
    _ encOut: UnsafeMutablePointer<UInt8>?,
    _ ctOut: UnsafeMutablePointer<UInt8>?, _ ctCapacity: Int,
    _ ctLength: UnsafeMutablePointer<Int>?
) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard #available(macOS 14.0, *) else {
            setError("CryptoKit HPKE needs macOS 14")
            return argErrUnavailable
        }
        guard let pkBytes = input(pkPointer, pkLength), let info = input(infoPointer, infoLength),
            let aad = input(aadPointer, aadLength), let plaintext = input(ptPointer, ptLength)
        else { return argErrArgument }
        let suite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)
        do {
            let pk = try P256.KeyAgreement.PublicKey(x963Representation: pkBytes)
            var sender = try HPKE.Sender(recipientKey: pk, ciphersuite: suite, info: info)
            let ct = try sender.seal(plaintext, authenticating: aad)
            guard writeFixed(sender.encapsulatedKey, encOut, 65) else {
                setError("enc is \(sender.encapsulatedKey.count) bytes, expected 65")
                return argErrOperation
            }
            return writeVariable(ct, ctOut, ctCapacity, ctLength)
        } catch {
            setError("HPKE seal failed: \(error)")
            return argErrOperation
        }
    }
}

// MARK: - Blob probe

/// Test 5 helper. Tries to read `bytes` as a software P-256 private key with each CryptoKit
/// parser. Returns a bit mask of the parsers that accepted it: 1 raw (32-byte scalar),
/// 2 x9.63 (04||X||Y||K), 4 DER (SEC1 or PKCS#8), 8 PEM. 0 means no parser accepted it.
@_cdecl("arg_sw_private_key_parsers")
public func arg_sw_private_key_parsers(_ pointer: UnsafePointer<UInt8>?, _ length: Int) -> Int32 {
    return autoreleasepool { () -> Int32 in
        clearError()
        guard let bytes = input(pointer, length) else { return argErrArgument }
        var mask: Int32 = 0
        if (try? P256.KeyAgreement.PrivateKey(rawRepresentation: bytes)) != nil { mask |= 1 }
        if (try? P256.KeyAgreement.PrivateKey(x963Representation: bytes)) != nil { mask |= 2 }
        if (try? P256.KeyAgreement.PrivateKey(derRepresentation: bytes)) != nil { mask |= 4 }
        if let text = String(data: bytes, encoding: .utf8),
            (try? P256.KeyAgreement.PrivateKey(pemRepresentation: text)) != nil
        {
            mask |= 8
        }
        return mask
    }
}
