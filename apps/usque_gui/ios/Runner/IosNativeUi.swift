import AuthenticationServices
import Flutter
import Foundation
import UIKit
import UniformTypeIdentifiers

final class IosZeroTrustCoordinator: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?
    private var activeAttempt: UUID?
    private var callbackUri: String?
    private var failureCode: String?
    private weak var channel: FlutterMethodChannel?

    init(channel: FlutterMethodChannel) {
        self.channel = channel
        super.init()
    }

    func begin(team: String, result: @escaping FlutterResult) {
        let trimmed = team.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let pattern = "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
        guard trimmed.range(of: pattern, options: .regularExpression) != nil,
              let url = URL(string: "https://\(trimmed).cloudflareaccess.com/warp")
        else {
            result(
                FlutterError(
                    code: "ZERO_TRUST_TEAM_INVALID",
                    message: "Enter a valid Cloudflare Zero Trust organization name.",
                    details: nil
                )
            )
            return
        }

        cancel()
        let attempt = UUID()
        activeAttempt = attempt

        let handler: ASWebAuthenticationSession.CompletionHandler = { [weak self] callbackURL, error in
            DispatchQueue.main.async {
                guard let self, self.activeAttempt == attempt else { return }
                self.session = nil
                if let callbackURL {
                    self.callbackUri = callbackURL.absoluteString
                    self.failureCode = nil
                } else {
                    let cancelled = (error as? ASWebAuthenticationSessionError)?.code == .canceledLogin
                    self.callbackUri = nil
                    self.failureCode = cancelled ? "ZERO_TRUST_LOGIN_CANCELLED" : "ZERO_TRUST_CALLBACK_INVALID"
                }
                self.channel?.invokeMethod("zeroTrustCallbackArrived", arguments: nil)
            }
        }

        let authSession: ASWebAuthenticationSession
        if #available(iOS 17.4, *) {
            authSession = ASWebAuthenticationSession(
                url: url,
                callback: .customScheme("com.cloudflare.warp"),
                completionHandler: handler
            )
        } else {
            authSession = ASWebAuthenticationSession(
                url: url,
                callbackURLScheme: "com.cloudflare.warp",
                completionHandler: handler
            )
        }
        authSession.presentationContextProvider = self
        authSession.prefersEphemeralWebBrowserSession = false
        self.session = authSession

        guard authSession.start() else {
            cancel()
            result(
                FlutterError(
                    code: "ZERO_TRUST_BROWSER_FAILED",
                    message: "iOS could not start the authentication browser.",
                    details: nil
                )
            )
            return
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 300) { [weak self] in
            guard let self, self.activeAttempt == attempt else { return }
            let current = self.session
            self.session = nil
            self.callbackUri = nil
            self.failureCode = "ZERO_TRUST_LOGIN_TIMEOUT"
            current?.cancel()
            self.channel?.invokeMethod("zeroTrustCallbackArrived", arguments: nil)
        }

        result(url.absoluteString)
    }

    func consume(result: @escaping FlutterResult) {
        let code = failureCode
        let uri = callbackUri
        activeAttempt = nil
        failureCode = nil
        callbackUri = nil
        if let code {
            result(
                FlutterError(
                    code: code,
                    message: "Cloudflare login did not complete.",
                    details: nil
                )
            )
        } else {
            result(uri)
        }
    }

    func cancel() {
        activeAttempt = nil
        callbackUri = nil
        failureCode = nil
        let existing = session
        session = nil
        existing?.cancel()
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        if let scene = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive }),
           let window = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first
        {
            return window
        }
        if let fallback = (UIApplication.shared.delegate as? FlutterAppDelegate)?.window {
            return fallback
        }
        return ASPresentationAnchor()
    }
}

final class IosDocumentCoordinator: NSObject, UIDocumentPickerDelegate {
    private enum Mode {
        case openSingle(maxBytes: Int)
        case openMultiple(maxBytes: Int)
        case exportFile(tempURL: URL)
    }

    private var activeMode: Mode?
    private var pendingResult: FlutterResult?

    private func topViewController() -> UIViewController? {
        let sceneRoot = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive || $0.activationState == .foregroundInactive })
            .flatMap { scene in
                scene.windows.first(where: { $0.isKeyWindow })?.rootViewController
                    ?? scene.windows.first?.rootViewController
            }
        guard var root = sceneRoot ?? (UIApplication.shared.delegate as? FlutterAppDelegate)?.window?.rootViewController else {
            return nil
        }
        while let presented = root.presentedViewController {
            root = presented
        }
        return root
    }

    func pickSingleFile(maxBytes: Int, types: [UTType], result: @escaping FlutterResult) {
        guard pendingResult == nil else {
            result(FlutterError(code: "IMPORT_FILE_BUSY", message: "Another file operation is active.", details: nil))
            return
        }
        guard let presenter = topViewController() else {
            result(FlutterError(code: "IMPORT_FILE_UNAVAILABLE", message: "Document picker unavailable.", details: nil))
            return
        }
        activeMode = .openSingle(maxBytes: maxBytes)
        pendingResult = result
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = self
        presenter.present(picker, animated: true)
    }

    func pickMultipleFiles(maxBytes: Int, types: [UTType], result: @escaping FlutterResult) {
        guard pendingResult == nil else {
            result(FlutterError(code: "IMPORT_FILE_BUSY", message: "Another file operation is active.", details: nil))
            return
        }
        guard let presenter = topViewController() else {
            result(FlutterError(code: "IMPORT_FILE_UNAVAILABLE", message: "Document picker unavailable.", details: nil))
            return
        }
        activeMode = .openMultiple(maxBytes: maxBytes)
        pendingResult = result
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
        picker.allowsMultipleSelection = true
        picker.delegate = self
        presenter.present(picker, animated: true)
    }

    func exportBytes(filename: String, data: Data, result: @escaping FlutterResult) {
        guard pendingResult == nil else {
            result(FlutterError(code: "EXPORT_FILE_BUSY", message: "Another file operation is active.", details: nil))
            return
        }
        guard let presenter = topViewController() else {
            result(FlutterError(code: "EXPORT_FILE_UNAVAILABLE", message: "Document picker unavailable.", details: nil))
            return
        }
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
            let fileURL = tempDir.appendingPathComponent(filename)
            try data.write(to: fileURL, options: .atomic)
            activeMode = .exportFile(tempURL: fileURL)
            pendingResult = result
            let picker = UIDocumentPickerViewController(forExporting: [fileURL], asCopy: true)
            picker.delegate = self
            presenter.present(picker, animated: true)
        } catch {
            try? FileManager.default.removeItem(at: tempDir)
            result(FlutterError(code: "EXPORT_WRITE_FAILED", message: "Could not prepare export file.", details: nil))
        }
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        let mode = activeMode
        let callback = pendingResult
        activeMode = nil
        pendingResult = nil
        if case let .exportFile(tempURL) = mode {
            cleanupTempFile(tempURL)
        }
        callback?(nil)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        let mode = activeMode
        let callback = pendingResult
        activeMode = nil
        pendingResult = nil
        guard let mode, let callback else { return }

        switch mode {
        case let .openSingle(maxBytes):
            guard let url = urls.first else {
                callback(nil)
                return
            }
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed { url.stopAccessingSecurityScopedResource() }
            }
            let name = url.lastPathComponent
            guard let data = try? Data(contentsOf: url) else {
                callback(["name": name, "error_code": "IMPORT_FILE_READ_FAILED"])
                return
            }
            if data.count > maxBytes {
                callback(["name": name, "error_code": "IMPORT_CONFIG_TOO_LARGE"])
                return
            }
            callback([
                "name": name,
                "bytes": FlutterStandardTypedData(bytes: data),
            ])

        case let .openMultiple(maxBytes):
            var items: [[String: Any]] = []
            for url in urls.prefix(16) {
                let accessed = url.startAccessingSecurityScopedResource()
                defer {
                    if accessed { url.stopAccessingSecurityScopedResource() }
                }
                let name = url.lastPathComponent
                if let data = try? Data(contentsOf: url), data.count <= maxBytes {
                    items.append([
                        "name": name,
                        "bytes": FlutterStandardTypedData(bytes: data),
                    ])
                } else {
                    items.append([
                        "name": name,
                        "error_code": "IMPORT_FILE_READ_FAILED",
                    ])
                }
            }
            callback(items)

        case let .exportFile(tempURL):
            cleanupTempFile(tempURL)
            callback(urls.first?.lastPathComponent ?? tempURL.lastPathComponent)
        }
    }

    private func cleanupTempFile(_ fileURL: URL) {
        let parent = fileURL.deletingLastPathComponent()
        if var zero = try? Data(contentsOf: fileURL) {
            zero.resetBytes(in: 0..<zero.count)
            try? zero.write(to: fileURL, options: .atomic)
        }
        try? FileManager.default.removeItem(at: parent)
    }
}
