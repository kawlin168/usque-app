import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
    private var engineBridge: IosEngineBridge?

    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        GeneratedPluginRegistrant.register(with: self)
        if let registrar = self.registrar(forPlugin: "UsqueIosEngineBridge") {
            engineBridge = IosEngineBridge(messenger: registrar.messenger())
        } else if let controller = window?.rootViewController as? FlutterViewController {
            engineBridge = IosEngineBridge(messenger: controller.binaryMessenger)
        }
        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }
}
