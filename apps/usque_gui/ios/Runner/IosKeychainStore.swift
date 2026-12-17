import CryptoKit
import Foundation
import Security

final class IosKeychainStore {
    private let service = "io.github.georgexie2333.usque.vault"
    private let masterKeyAccount = "__chain_master_key_v1__"
    private let lock = NSLock()
    private var cachedMasterKey: SymmetricKey?

    func handleCallback(
        op: Int32,
        profileId: String,
        recordKind: Int32,
        input: Data,
        outBuf: UnsafeMutablePointer<UInt8>?,
        outCap: Int,
        outLen: UnsafeMutablePointer<Int>?
    ) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        let account = "\(profileId):\(recordKind)"
        switch op {
        case 0: // GET
            guard let data = readItem(account: account) else {
                outLen?.pointee = 0
                return 1
            }
            guard let outBuf, let outLen, data.count <= outCap else {
                return -1
            }
            data.copyBytes(to: outBuf, count: data.count)
            outLen.pointee = data.count
            return 0

        case 1: // PUT
            return writeItem(account: account, data: input) ? 0 : -1

        case 2: // DELETE
            return deleteItem(account: account) ? 0 : -1

        case 3: // CLEAR_ALL
            cachedMasterKey = nil
            return clearAllItems() ? 0 : -1

        case 4: // ENCRYPT_CHAIN (profileId carries UUID AAD)
            guard let outBuf, let outLen else { return -1 }
            guard let key = loadOrCreateMasterKey(),
                  let aad = profileId.data(using: .utf8),
                  let sealed = try? AES.GCM.seal(input, using: key, authenticating: aad),
                  let combined = sealed.combined,
                  combined.count <= outCap
            else {
                return -1
            }
            combined.copyBytes(to: outBuf, count: combined.count)
            outLen.pointee = combined.count
            return 0

        case 5: // DECRYPT_CHAIN (profileId carries UUID AAD)
            guard let outBuf, let outLen else { return -1 }
            guard let key = loadOrCreateMasterKey(),
                  let aad = profileId.data(using: .utf8),
                  let box = try? AES.GCM.SealedBox(combined: input),
                  let opened = try? AES.GCM.open(box, using: key, authenticating: aad),
                  opened.count <= outCap
            else {
                return -1
            }
            opened.copyBytes(to: outBuf, count: opened.count)
            outLen.pointee = opened.count
            return 0

        default:
            return -1
        }
    }

    private func loadOrCreateMasterKey() -> SymmetricKey? {
        if let existing = cachedMasterKey {
            return existing
        }
        if let stored = readItem(account: masterKeyAccount), stored.count == 32 {
            let key = SymmetricKey(data: stored)
            cachedMasterKey = key
            return key
        }
        let generated = SymmetricKey(size: .bits256)
        let raw = generated.withUnsafeBytes { Data($0) }
        guard writeItem(account: masterKeyAccount, data: raw) else {
            return nil
        }
        cachedMasterKey = generated
        return generated
    }

    private func readItem(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return data
    }

    private func writeItem(account: String, data: Data) -> Bool {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = baseQuery
            for (k, v) in attributes {
                addQuery[k] = v
            }
            return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
        }
        _ = SecItemDelete(baseQuery as CFDictionary)
        var addQuery = baseQuery
        for (k, v) in attributes {
            addQuery[k] = v
        }
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    private func deleteItem(account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    private func clearAllItems() -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}
