import Flutter
import Foundation
import NetworkExtension
import UIKit
import UniformTypeIdentifiers

private enum RustOutcome {
    case success(Any?)
    case failure(FlutterError)
}

final class IosEngineBridge: NSObject, FlutterStreamHandler {
    private let methodChannel: FlutterMethodChannel
    private let eventChannel: FlutterEventChannel
    private let keychainStore = IosKeychainStore()
    private let documentCoordinator = IosDocumentCoordinator()
    private let zeroTrustCoordinator: IosZeroTrustCoordinator
    private let workerQueue = DispatchQueue(label: "io.github.georgexie2333.usque.bridge", qos: .userInitiated)
    private let eventLock = NSLock()
    private var eventSink: FlutterEventSink?
    private var appHandle: OpaquePointer?
    private var vpnStatusObserver: NSObjectProtocol?
    private var pollTimer: DispatchSourceTimer?
    private var lastConnectProfile: [String: Any]?
    private let configDirectory: URL

    init(messenger: FlutterBinaryMessenger) {
        self.methodChannel = FlutterMethodChannel(
            name: "io.github.georgexie2333.usque/engine",
            binaryMessenger: messenger
        )
        self.eventChannel = FlutterEventChannel(
            name: "io.github.georgexie2333.usque/engine_events",
            binaryMessenger: messenger
        )
        self.zeroTrustCoordinator = IosZeroTrustCoordinator(channel: self.methodChannel)
        self.configDirectory = Self.resolveConfigDirectory()
        super.init()

        try? FileManager.default.createDirectory(at: configDirectory, withIntermediateDirectories: true)

        let dirPath = configDirectory.path
        let context = Unmanaged.passUnretained(self).toOpaque()
        self.appHandle = dirPath.withCString { cStr in
            usque_ios_app_create(
                UnsafeRawPointer(cStr).assumingMemoryBound(to: UInt8.self),
                dirPath.utf8.count,
                { ctx, op, profPtr, profLen, kind, dataPtr, dataLen, outBuf, outCap, outLen in
                    guard let ctx else { return -1 }
                    let bridge = Unmanaged<IosEngineBridge>.fromOpaque(ctx).takeUnretainedValue()
                    let profileId: String
                    if let profPtr, profLen > 0 {
                        profileId = String(
                            decoding: UnsafeBufferPointer(start: profPtr, count: profLen),
                            as: UTF8.self
                        )
                    } else {
                        profileId = ""
                    }
                    let input: Data
                    if let dataPtr, dataLen > 0 {
                        input = Data(bytes: dataPtr, count: dataLen)
                    } else {
                        input = Data()
                    }
                    return bridge.keychainStore.handleCallback(
                        op: op,
                        profileId: profileId,
                        recordKind: kind,
                        input: input,
                        outBuf: outBuf,
                        outCap: outCap,
                        outLen: outLen
                    )
                },
                { ctx, jsonPtr, jsonLen in
                    guard let ctx, let jsonPtr, jsonLen > 0 else { return }
                    let bridge = Unmanaged<IosEngineBridge>.fromOpaque(ctx).takeUnretainedValue()
                    let payload = Data(bytes: jsonPtr, count: jsonLen)
                    bridge.publishJsonEventData(payload)
                },
                context
            )
        }

        methodChannel.setMethodCallHandler { [weak self] call, result in
            self?.handle(call: call, result: result)
        }
        eventChannel.setStreamHandler(self)

        vpnStatusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.pushCurrentSnapshot()
        }
    }

    deinit {
        if let obs = vpnStatusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        stopPollTimer()
        if let handle = appHandle {
            usque_ios_app_destroy(handle)
        }
    }

    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        eventLock.lock()
        eventSink = events
        eventLock.unlock()
        startPollTimer()
        pushCurrentSnapshot()
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        stopPollTimer()
        eventLock.lock()
        eventSink = nil
        eventLock.unlock()
        return nil
    }

    private func startPollTimer() {
        stopPollTimer()
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1))
        timer.setEventHandler { [weak self] in
            self?.pollVpnSnapshotIfActive()
        }
        timer.resume()
        pollTimer = timer
    }

    private func stopPollTimer() {
        pollTimer?.cancel()
        pollTimer = nil
    }

    private func publishEventMap(_ map: [String: Any]) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.eventLock.lock()
            let sink = self.eventSink
            self.eventLock.unlock()
            sink?(map)
        }
    }

    private func publishJsonEventData(_ data: Data) {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return
        }
        publishEventMap(obj)
    }

    private static func resolveConfigDirectory() -> URL {
        var groups = ["group.io.github.georgexie2333.usque"]
        if let bundleId = Bundle.main.bundleIdentifier {
            let dynamicGroup = "group.\(bundleId)"
            if !groups.contains(dynamicGroup) {
                groups.insert(dynamicGroup, at: 0)
            }
        }
        for groupId in groups {
            if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupId) {
                return container.appendingPathComponent("usque_config", isDirectory: true)
            }
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport.appendingPathComponent("usque_config", isDirectory: true)
    }

    private static func embeddedTunnelBundleIdentifier() -> String? {
        guard let pluginsURL = Bundle.main.builtInPlugInsURL,
              let entries = try? FileManager.default.contentsOfDirectory(
                  at: pluginsURL,
                  includingPropertiesForKeys: nil
              )
        else {
            return nil
        }
        for entry in entries where entry.pathExtension == "appex" {
            let plistURL = entry.appendingPathComponent("Info.plist")
            if let data = try? Data(contentsOf: plistURL),
               let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
               let bundleId = plist["CFBundleIdentifier"] as? String,
               !bundleId.isEmpty
            {
                return bundleId
            }
        }
        return nil
    }

    private func handle(call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "beginControlOperation":
            result(["owner_token": UUID().uuidString.lowercased()])

        case "endControlOperation":
            result(nil)

        case "getOnboardingPermissions", "prepareOnboardingPermissions":
            result(["notification": "notRequired"])

        case "consumeLaunchTarget":
            result(nil)

        case "platformPreferences":
            result([
                "start_on_boot": false,
                "close_to_tray": false,
                "tray_available": false,
                "hide_from_recents": false,
            ])

        case "setStartOnBoot", "setHideFromRecents", "updatePlatformLocale",
             "cancelProtonHumanVerification", "requestAddQuickSettingsTile",
             "openAlwaysOnVpnSettings", "verifyUpdatePackage":
            result(nil)

        case "perAppProxy", "setPerAppProxy":
            result([
                "mode": "off",
                "package_names": [String](),
                "bypass_package_names": [String](),
            ])

        case "listInstalledApps":
            result([[String: Any]]())

        case "getAppIcon":
            result(nil)

        case "getUpdateCacheDirectory":
            let cache = FileManager.default.temporaryDirectory.appendingPathComponent("usque_updates", isDirectory: true)
            try? FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
            result(cache.path)

        case "installUpdatePackage":
            result(
                FlutterError(
                    code: "UPDATE_PLATFORM_UNSUPPORTED",
                    message: "Automatic package installation is unsupported on iOS.",
                    details: nil
                )
            )

        case "beginZeroTrustLogin":
            guard let args = call.arguments as? [String: Any],
                  let team = args["team_name"] as? String
            else {
                result(FlutterError(code: "ZERO_TRUST_TEAM_INVALID", message: "Missing team name.", details: nil))
                return
            }
            zeroTrustCoordinator.begin(team: team, result: result)

        case "consumeZeroTrustCallback":
            zeroTrustCoordinator.consume(result: result)

        case "cancelZeroTrustLogin":
            zeroTrustCoordinator.cancel()
            result(nil)

        case "readWarpConfiguration":
            documentCoordinator.pickSingleFile(
                maxBytes: 32 * 1024,
                types: [.json, .data, .plainText],
                result: result
            )

        case "readChainConfigurations":
            documentCoordinator.pickMultipleFiles(
                maxBytes: 512 * 1024,
                types: [.item],
                result: result
            )

        case "copyLicenseKey":
            invokeRustAsync(method: "getLicenseKey", arguments: call.arguments) { outcome in
                switch outcome {
                case let .success(value):
                    if let dict = value as? [String: Any],
                       let license = dict["license_key"] as? String,
                       !license.isEmpty
                    {
                        UIPasteboard.general.setItems(
                            [[UTType.plainText.identifier: license]],
                            options: [
                                .localOnly: true,
                                .expirationDate: Date().addingTimeInterval(90),
                            ]
                        )
                    }
                    result(nil)
                case let .failure(err):
                    result(err)
                }
            }

        case "exportWarpSecret":
            invokeRustAsync(method: "exportWarpSecretJson", arguments: call.arguments) { [weak self] outcome in
                switch outcome {
                case let .success(value):
                    guard let self,
                          let dict = value as? [String: Any],
                          let configText = dict["config_json"] as? String,
                          let data = configText.data(using: .utf8)
                    else {
                        result(FlutterError(code: "EXPORT_FAILED", message: "Could not serialize credentials.", details: nil))
                        return
                    }
                    self.documentCoordinator.exportBytes(filename: "config.json", data: data, result: result)
                case let .failure(err):
                    result(err)
                }
            }

        case "exportDiagnostics":
            fetchSnapshotMap { [weak self] snap in
                guard let self else { return }
                var mergedArgs = (call.arguments as? [String: Any]) ?? [:]
                mergedArgs["live_snapshot"] = snap
                self.invokeRustAsync(method: "buildDiagnosticBundle", arguments: mergedArgs) { outcome in
                    switch outcome {
                    case let .success(value):
                        guard let dict = value as? [String: Any],
                              let bundleText = dict["bundle_json"] as? String,
                              let data = bundleText.data(using: .utf8)
                        else {
                            result(FlutterError(code: "DIAGNOSTICS_EXPORT_FAILED", message: "Could not build diagnostic bundle.", details: nil))
                            return
                        }
                        self.documentCoordinator.exportBytes(
                            filename: "usque-ios-diagnostics.json",
                            data: data,
                            result: result
                        )
                    case let .failure(err):
                        result(err)
                    }
                }
            }

        case "connect":
            let profileArgs = (call.arguments as? [String: Any]) ?? [:]
            lastConnectProfile = profileArgs
            connectSession(profileArgs: profileArgs, result: result)

        case "retry":
            if let last = lastConnectProfile {
                connectSession(profileArgs: last, result: result)
            } else {
                invokeRustAsync(method: "activeProfileMap", arguments: nil) { [weak self] outcome in
                    switch outcome {
                    case let .success(value):
                        if let map = value as? [String: Any] {
                            self?.lastConnectProfile = map
                            self?.connectSession(profileArgs: map, result: result)
                        } else {
                            result(FlutterError(code: "CONFIGURATION_INVALID", message: "No active profile.", details: nil))
                        }
                    case let .failure(err):
                        result(err)
                    }
                }
            }

        case "disconnect":
            disconnectSession(result: result)

        case "snapshot":
            fetchSnapshotMap { map in
                result(map)
            }

        case "clearAllData":
            stopSystemVpnTunnel { [weak self] in
                self?.invokeRustAsync(method: "clearAllData", arguments: call.arguments) { outcome in
                    switch outcome {
                    case .success:
                        result(nil)
                    case let .failure(err):
                        result(err)
                    }
                }
            }

        case "protonVpn":
            var args = (call.arguments as? [String: Any]) ?? [:]
            if let typed = args["sensitive_input"] as? FlutterStandardTypedData {
                args["sensitive_input_b64"] = typed.data.base64EncodedString()
                args.removeValue(forKey: "sensitive_input")
            }
            invokeRustAsync(method: "protonVpn", arguments: args) { outcome in
                switch outcome {
                case let .success(value):
                    guard var dict = value as? [String: Any] else {
                        result(FlutterError(code: "PROTON_INVALID_RESPONSE", message: "Invalid Proton response.", details: nil))
                        return
                    }
                    if let b64 = dict.removeValue(forKey: "sensitive_handoff_b64") as? String,
                       let decoded = Data(base64Encoded: b64)
                    {
                        dict["sensitive_handoff"] = FlutterStandardTypedData(bytes: decoded)
                    }
                    result(dict)
                case let .failure(err):
                    result(err)
                }
            }

        default:
            let sanitized = sanitizeFlutterArguments(call.arguments)
            invokeRustAsync(method: call.method, arguments: sanitized) { [weak self] outcome in
                switch outcome {
                case let .success(value):
                    if call.method == "reconfigureActiveProfile" || call.method == "saveNetworkSettings" {
                        self?.forwardReconfigureToTunnelIfConnected(sanitized)
                    }
                    result(value)
                case let .failure(err):
                    result(err)
                }
            }
        }
    }

    private func connectSession(profileArgs: [String: Any], result: @escaping FlutterResult) {
        var req = sanitizeFlutterArguments(profileArgs) as? [String: Any] ?? [:]
        let extensionId = Self.embeddedTunnelBundleIdentifier()
        req["vpn_extension_available"] = (extensionId != nil)

        invokeRustAsync(method: "prepareConnect", arguments: req) { [weak self] outcome in
            guard let self else { return }
            switch outcome {
            case let .success(value):
                guard let dict = value as? [String: Any],
                      let mode = dict["mode"] as? String
                else {
                    result(FlutterError(code: "ENGINE_UNAVAILABLE", message: "Invalid connection plan.", details: nil))
                    return
                }

                if mode == "local_proxy" {
                    let snap = (dict["snapshot"] as? [String: Any]) ?? ["phase": "connected"]
                    self.publishEventMap(snap)
                    result(snap)
                    return
                }

                guard let extBundleId = extensionId,
                      let sessionJson = dict["session_json"] as? String
                else {
                    result(
                        FlutterError(
                            code: "VPN_PERMISSION_DENIED",
                            message: "The PacketTunnel VPN extension is unavailable in this build. Turn off VPN in Proxy settings to use local SOCKS5/HTTP proxy mode.",
                            details: nil
                        )
                    )
                    return
                }

                // Write fallback pending-session.json in configDirectory too.
                let pendingFile = self.configDirectory.appendingPathComponent("pending-session.json")
                try? sessionJson.data(using: .utf8)?.write(to: pendingFile, options: .atomic)

                self.startSystemVpnTunnel(
                    extensionBundleId: extBundleId,
                    sessionJson: sessionJson,
                    result: result
                )

            case let .failure(err):
                result(err)
            }
        }
    }

    private func startSystemVpnTunnel(
        extensionBundleId: String,
        sessionJson: String,
        result: @escaping FlutterResult
    ) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, loadError in
            if loadError != nil {
                result(
                    FlutterError(
                        code: "VPN_PERMISSION_DENIED",
                        message: "iOS denied access to VPN configurations. Verify your signing certificate includes the NetworkExtension entitlement.",
                        details: nil
                    )
                )
                return
            }

            let manager = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleId
            }) ?? managers?.first ?? NETunnelProviderManager()

            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = extensionBundleId
            proto.serverAddress = "Cloudflare WARP (MASQUE)"
            proto.providerConfiguration = ["session_json": sessionJson]
            proto.disconnectOnSleep = false

            manager.protocolConfiguration = proto
            manager.localizedDescription = "Usque"
            manager.isEnabled = true

            manager.saveToPreferences { saveError in
                if saveError != nil {
                    result(
                        FlutterError(
                            code: "VPN_PERMISSION_DENIED",
                            message: "VPN configuration permission was not granted.",
                            details: nil
                        )
                    )
                    return
                }

                manager.loadFromPreferences { reloadError in
                    if reloadError != nil {
                        result(
                            FlutterError(
                                code: "VPN_PERMISSION_LAUNCH_FAILED",
                                message: "Could not reload VPN configuration.",
                                details: nil
                            )
                        )
                        return
                    }

                    do {
                        try (manager.connection as? NETunnelProviderSession)?.startVPNTunnel(
                            options: ["session_json": sessionJson as NSString]
                        )
                        let snap = self?.mapNeStatusToSnapshot(manager.connection.status) ?? [
                            "phase": "preparing",
                            "frontends": [["kind": "tunnel", "phase": "preparing"]],
                        ]
                        self?.publishEventMap(snap)
                        result(snap)
                    } catch {
                        result(
                            FlutterError(
                                code: "VPN_PERMISSION_LAUNCH_FAILED",
                                message: "Could not start the iOS PacketTunnel session.",
                                details: nil
                            )
                        )
                    }
                }
            }
        }
    }

    private func disconnectSession(result: @escaping FlutterResult) {
        stopSystemVpnTunnel { [weak self] in
            guard let self else { return }
            self.invokeRustAsync(method: "disconnect", arguments: nil) { outcome in
                switch outcome {
                case let .success(value):
                    let snap = (value as? [String: Any]) ?? ["phase": "disconnected"]
                    self.publishEventMap(snap)
                    result(snap)
                case let .failure(err):
                    result(err)
                }
            }
        }
    }

    private func stopSystemVpnTunnel(completion: @escaping () -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            if let managers {
                for manager in managers where manager.connection.status != .disconnected && manager.connection.status != .invalid {
                    manager.connection.stopVPNTunnel()
                }
            }
            completion()
        }
    }

    private func forwardReconfigureToTunnelIfConnected(_ profileObj: Any?) {
        guard let profile = profileObj as? [String: Any] else { return }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            guard let session = managers?.first?.connection as? NETunnelProviderSession,
                  session.status == .connected
            else {
                return
            }
            let msg: [String: Any] = ["action": "reconfigure", "profile": profile]
            if let data = try? JSONSerialization.data(withJSONObject: msg) {
                try? session.sendProviderMessage(data) { _ in }
            }
        }
    }

    private func pollVpnSnapshotIfActive() {
        eventLock.lock()
        let hasListener = (eventSink != nil)
        eventLock.unlock()
        guard hasListener else { return }
        pushCurrentSnapshot()
    }

    private func pushCurrentSnapshot() {
        fetchSnapshotMap { [weak self] map in
            self?.publishEventMap(map)
        }
    }

    private func fetchSnapshotMap(completion: @escaping ([String: Any]) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self else { return }
            if let manager = managers?.first,
               let session = manager.connection as? NETunnelProviderSession,
               manager.connection.status != .disconnected && manager.connection.status != .invalid
            {
                if manager.connection.status == .connected || manager.connection.status == .reasserting {
                    let reqData = Data("{\"action\":\"snapshot\"}".utf8)
                    do {
                        try session.sendProviderMessage(reqData) { response in
                            if let response,
                               let json = (try? JSONSerialization.jsonObject(with: response)) as? [String: Any]
                            {
                                DispatchQueue.main.async { completion(json) }
                            } else {
                                DispatchQueue.main.async {
                                    completion(self.mapNeStatusToSnapshot(manager.connection.status))
                                }
                            }
                        }
                        return
                    } catch {
                        completion(self.mapNeStatusToSnapshot(manager.connection.status))
                        return
                    }
                } else {
                    completion(self.mapNeStatusToSnapshot(manager.connection.status))
                    return
                }
            }

            self.invokeRustAsync(method: "snapshot", arguments: nil) { outcome in
                switch outcome {
                case let .success(value):
                    completion((value as? [String: Any]) ?? ["phase": "disconnected"])
                case .failure:
                    completion(["phase": "disconnected"])
                }
            }
        }
    }

    private func mapNeStatusToSnapshot(_ status: NEVPNStatus) -> [String: Any] {
        switch status {
        case .connecting:
            return [
                "phase": "preparing",
                "tun_interface_present": false,
                "frontends": [["kind": "tunnel", "phase": "preparing"]],
            ]
        case .connected:
            return [
                "phase": "connected",
                "tun_interface_present": true,
                "frontends": [["kind": "tunnel", "phase": "active"]],
            ]
        case .reasserting:
            return [
                "phase": "reconnecting",
                "tun_interface_present": true,
                "frontends": [["kind": "tunnel", "phase": "reconnecting"]],
            ]
        case .disconnecting:
            return [
                "phase": "disconnecting",
                "tun_interface_present": false,
                "frontends": [["kind": "tunnel", "phase": "disabled"]],
            ]
        case .disconnected, .invalid:
            return [
                "phase": "disconnected",
                "tun_interface_present": false,
                "frontends": [["kind": "tunnel", "phase": "disabled"]],
            ]
        @unknown default:
            return ["phase": "disconnected"]
        }
    }

    private func sanitizeFlutterArguments(_ value: Any?) -> Any? {
        guard let value else { return nil }
        if let typed = value as? FlutterStandardTypedData {
            return typed.data.base64EncodedString()
        }
        if let dict = value as? [AnyHashable: Any] {
            var out: [String: Any] = [:]
            for (k, v) in dict {
                let key = String(describing: k)
                if key == "configuration", let typed = v as? FlutterStandardTypedData {
                    out["configuration_b64"] = typed.data.base64EncodedString()
                } else if let converted = sanitizeFlutterArguments(v) {
                    out[key] = converted
                }
            }
            return out
        }
        if let list = value as? [Any] {
            return list.compactMap { sanitizeFlutterArguments($0) }
        }
        return value
    }

    private func invokeRustAsync(
        method: String,
        arguments: Any?,
        completion: @escaping (RustOutcome) -> Void
    ) {
        guard let handle = appHandle else {
            DispatchQueue.main.async {
                completion(
                    .failure(
                        FlutterError(
                            code: "ENGINE_UNAVAILABLE",
                            message: "The native Usque iOS runtime failed to initialize.",
                            details: nil
                        )
                    )
                )
            }
            return
        }

        let argsData: Data
        if let arguments, JSONSerialization.isValidJSONObject(arguments),
           let encoded = try? JSONSerialization.data(withJSONObject: arguments)
        {
            argsData = encoded
        } else {
            argsData = Data("{}".utf8)
        }

        workerQueue.async {
            var outBuf = UsqueIosBuffer(data: nil, len: 0)
            let methodUtf8 = Array(method.utf8)
            let status = methodUtf8.withUnsafeBufferPointer { mPtr -> Int32 in
                argsData.withUnsafeBytes { aRaw -> Int32 in
                    usque_ios_app_invoke(
                        handle,
                        mPtr.baseAddress,
                        methodUtf8.count,
                        aRaw.bindMemory(to: UInt8.self).baseAddress,
                        argsData.count,
                        &outBuf
                    )
                }
            }
            defer { usque_ios_buffer_free(outBuf) }

            let payload: Data
            if let ptr = outBuf.data, outBuf.len > 0 {
                payload = Data(bytes: ptr, count: outBuf.len)
            } else {
                payload = Data()
            }

            if status == 0 {
                let decoded: Any?
                if payload.isEmpty || payload == Data("null".utf8) {
                    decoded = nil
                } else {
                    decoded = try? JSONSerialization.jsonObject(with: payload, options: .fragmentsAllowed)
                }
                DispatchQueue.main.async {
                    completion(.success(decoded))
                }
            } else {
                var code = "ENGINE_ERROR"
                var message = "The native engine rejected this operation."
                if let errObj = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any] {
                    if let c = errObj["code"] as? String, !c.isEmpty { code = c }
                    if let m = errObj["message"] as? String, !m.isEmpty { message = m }
                }
                DispatchQueue.main.async {
                    completion(.failure(FlutterError(code: code, message: message, details: nil)))
                }
            }
        }
    }
}
