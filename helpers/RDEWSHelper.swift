// RDEWSHelper.swift
// Module 3 Native macOS Helper (Swift / SwiftUI, Apple Silicon arm64)
// Provides ONLY:
//   1. Native macOS notification delivery via UserNotifications (UNUserNotificationCenter)
//   2. Touch ID / device-owner authentication via LocalAuthentication (LAContext)
//
// Does NOT create a second filesystem monitoring agent.
// Does NOT store, collect, or transmit fingerprint images or raw biometric data.
// Does NOT block external applications from modifying files.

import Foundation
import SwiftUI
import AppKit
import UserNotifications
import LocalAuthentication

// MARK: - Models

struct HelperAlert: Codable, Identifiable {
    let id: Int
    let timestamp: String?
    let score: Int
    let level: String
    let reason: String
    let session_id: Int
    let acknowledged: Bool?
}

struct PendingResponse: Codable {
    let monitoring_active: Bool?
    let active_target: String?
    let alerts: [HelperAlert]
    let bulk_warning: BulkWarningPayload?
    let latest_score: Int?
    let latest_level: String?
}

struct BulkWarningPayload: Codable {
    let active: Bool
    let burst_type: String?
    let event_count: Int?
    let time_window_seconds: Int?
    let risk_level: String?
    let risk_score: Int?
    let alert_id: Int?
    let reason: String?
}

// MARK: - Native Bridges (UserNotifications & LocalAuthentication)

enum NativeBridge {
    static func permissionString(_ status: UNAuthorizationStatus) -> String {
        switch status {
        case .authorized: return "authorized"
        case .provisional: return "authorized"
        case .denied: return "denied"
        case .notDetermined: return "not_determined"
        @unknown default: return "unknown"
        }
    }

    static func jsonString(_ dict: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
              let text = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return text
    }

    static func checkStatus() -> [String: Any] {
        var notifStatus = "not_determined"
        let sema = DispatchSemaphore(value: 0)
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            notifStatus = permissionString(settings.authorizationStatus)
            sema.signal()
        }
        sema.wait()

        let ctx = LAContext()
        var bioErr: NSError?
        let bioAvailable = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr)
        var ownerErr: NSError?
        let ownerAvailable = ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &ownerErr)

        var biometryName = "none"
        if #available(macOS 10.13.2, *) {
            switch ctx.biometryType {
            case .touchID: biometryName = "touchID"
            case .faceID: biometryName = "faceID"
            case .opticID: biometryName = "opticID"
            default: biometryName = "none"
            }
        }

        let detail = bioErr?.localizedDescription ?? ownerErr?.localizedDescription ?? "ready"
        return [
            "bundle_id": Bundle.main.bundleIdentifier ?? "none",
            "notification_status": notifStatus,
            "touchid_available": bioAvailable,
            "device_owner_available": ownerAvailable,
            "biometry": biometryName,
            "detail": detail,
        ]
    }

    static func sendNotification(title: String, body: String, alertId: String) -> (Bool, [String: Any]) {
        let center = UNUserNotificationCenter.current()
        let sema = DispatchSemaphore(value: 0)
        var outSuccess = false
        var outPayload: [String: Any] = ["sent": false, "permission": "unknown", "reason": "unknown"]

        center.getNotificationSettings { settings in
            let perm = permissionString(settings.authorizationStatus)
            if settings.authorizationStatus == .denied {
                outPayload = [
                    "sent": false,
                    "permission": "denied",
                    "reason": "Notification permission denied in System Settings -> Notifications -> RD-EWS Helper",
                ]
                sema.signal()
                return
            }

            let postBlock = {
                let content = UNMutableNotificationContent()
                content.title = title
                content.body = body
                content.sound = .default

                let reqId = alertId.isEmpty
                    ? "rdews-\(abs((title + body).hashValue))"
                    : "rdews-alert-\(alertId)"
                let req = UNNotificationRequest(identifier: reqId, content: content, trigger: nil)
                center.add(req) { err in
                    if let err = err {
                        outPayload = [
                            "sent": false,
                            "permission": perm,
                            "reason": err.localizedDescription,
                        ]
                    } else {
                        outSuccess = true
                        outPayload = [
                            "sent": true,
                            "permission": "authorized",
                            "reason": "delivered",
                        ]
                    }
                    sema.signal()
                }
            }

            if settings.authorizationStatus == .notDetermined {
                center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, reqErr in
                    if let reqErr = reqErr {
                        outPayload = ["sent": false, "permission": "error", "reason": reqErr.localizedDescription]
                        sema.signal()
                    } else if !granted {
                        outPayload = [
                            "sent": false,
                            "permission": "denied",
                            "reason": "User declined macOS notification permission",
                        ]
                        sema.signal()
                    } else {
                        postBlock()
                    }
                }
            } else {
                postBlock()
            }
        }

        _ = sema.wait(timeout: .now() + 8.0)
        // Pump RunLoop briefly so UserNotifications XPC finishes delivery
        RunLoop.current.run(until: Date().addingTimeInterval(0.6))
        return (outSuccess, outPayload)
    }

    static func evaluateTouchID(reason: String) -> (Bool, [String: Any]) {
        let context = LAContext()
        var bioErr: NSError?
        var ownerErr: NSError?

        let bioReady = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr)
        let ownerReady = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &ownerErr)

        var biometryName = "none"
        if #available(macOS 10.13.2, *) {
            if context.biometryType == .touchID { biometryName = "touchID" }
        }

        guard ownerReady else {
            let statusCode = classifyLAError(ownerErr ?? bioErr)
            let msg = ownerErr?.localizedDescription ?? bioErr?.localizedDescription ?? "Touch ID / device authentication unavailable"
            return (false, [
                "success": false,
                "status": statusCode,
                "biometry": biometryName,
                "reason": msg,
            ])
        }

        let sema = DispatchSemaphore(value: 0)
        var authOK = false
        var resultPayload: [String: Any] = ["success": false, "status": "failed", "reason": "unknown"]

        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
            if success {
                authOK = true
                resultPayload = [
                    "success": true,
                    "status": "acknowledged",
                    "biometry": bioReady ? biometryName : "device_owner",
                    "method": "touch_id",
                    "reason": bioReady ? "Touch ID authentication succeeded" : "Device owner authentication succeeded",
                ]
            } else {
                let nsErr = error as NSError?
                let st = classifyLAError(nsErr)
                let msg = nsErr?.localizedDescription ?? "Authentication failed"
                resultPayload = [
                    "success": false,
                    "status": st,
                    "biometry": biometryName,
                    "reason": msg,
                ]
            }
            sema.signal()
        }

        sema.wait()
        return (authOK, resultPayload)
    }

    static func classifyLAError(_ err: NSError?) -> String {
        guard let err = err, err.domain == LAError.errorDomain,
              let code = LAError.Code(rawValue: err.code) else {
            return "unavailable"
        }
        switch code {
        case .userCancel, .appCancel, .systemCancel:
            return "cancelled"
        case .biometryNotEnrolled:
            return "not_enrolled"
        case .biometryNotAvailable:
            return "unavailable"
        case .biometryLockout:
            return "lockout"
        case .authenticationFailed:
            return "failed"
        case .passcodeNotSet:
            return "unavailable"
        default:
            return "failed"
        }
    }
}

// MARK: - Helper Daemon / Menu Bar Controller

@MainActor
final class HelperViewModel: ObservableObject {
    @Published var backendURL: String
    @Published var connected: Bool = false
    @Published var monitoringActive: Bool = false
    @Published var activeTarget: String? = nil
    @Published var notificationPermission: String = "checking"
    @Published var touchIDAvailable: Bool = false
    @Published var latestScore: Int = 0
    @Published var latestLevel: String = "Normal"
    @Published var pendingAlerts: [HelperAlert] = []
    @Published var bulkWarning: BulkWarningPayload? = nil
    @Published var statusMessage: String = "Initializing helper…"

    private var timer: Timer?
    private var deliveredAlertIDs: Set<Int> = []
    private var inFlightAlertIDs: Set<Int> = []
    private var token: String = ""

    init() {
        self.backendURL = Self.loadBackendURL()
        self.token = Self.loadToken()
        refreshCapabilities()
        let vm = self
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
            vm.requestNotificationPermissionOnStartup()
        }
        startPolling()
    }

    static func projectRootURL() -> URL {
        return Bundle.main.bundleURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    static func loadBackendURL() -> String {
        if let url = ProcessInfo.processInfo.environment["RD_BACKEND_URL"], !url.isEmpty {
            return url.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let cfgFile = projectRootURL().appendingPathComponent("instance/.helper_config.json")
        if let data = try? Data(contentsOf: cfgFile),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let url = obj["backend_url"] as? String, !url.isEmpty {
            return url.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let port = ProcessInfo.processInfo.environment["PORT"] ?? "5050"
        return "http://127.0.0.1:\(port)"
    }

    static func loadToken() -> String {
        if let envTok = ProcessInfo.processInfo.environment["RD_HELPER_TOKEN"], !envTok.isEmpty {
            return envTok.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let tokenFile = projectRootURL().appendingPathComponent("instance/.helper_token")
        if let content = try? String(contentsOf: tokenFile, encoding: .utf8) {
            return content.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ""
    }

    func refreshCapabilities() {
        let st = NativeBridge.checkStatus()
        self.notificationPermission = (st["notification_status"] as? String) ?? "unknown"
        self.touchIDAvailable = (st["device_owner_available"] as? Bool) ?? false
    }

    func requestNotificationPermissionOnStartup() {
        let vm = self
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            Task { @MainActor in
                vm.notificationPermission = granted ? "authorized" : "denied"
                vm.postHelperStatus()
            }
        }
    }

    func startPolling() {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { [weak self] _ in
            let target = self
            Task { @MainActor in
                target?.pollBackend()
            }
        }
        pollBackend()
    }

    private func authorizedRequest(path: String, method: String = "GET", body: [String: Any]? = nil) -> URLRequest? {
        guard let url = URL(string: backendURL + path) else { return nil }
        var req = URLRequest(url: url, timeoutInterval: 4.0)
        req.httpMethod = method
        if token.isEmpty {
            token = Self.loadToken()
        }
        if !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let body = body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body, options: [])
        }
        return req
    }

    func postHelperStatus() {
        refreshCapabilities()
        let payload: [String: Any] = [
            "permission_status": notificationPermission,
            "touchid_available": touchIDAvailable,
            "helper_running": true,
        ]
        guard let req = authorizedRequest(path: "/api/helper/status", method: "POST", body: payload) else { return }
        URLSession.shared.dataTask(with: req) { _, _, _ in }.resume()
    }

    func pollBackend() {
        let updatedURL = Self.loadBackendURL()
        if updatedURL != backendURL {
            backendURL = updatedURL
        }
        if token.isEmpty {
            token = Self.loadToken()
        }
        postHelperStatus()
        guard let req = authorizedRequest(path: "/api/helper/pending") else { return }
        URLSession.shared.dataTask(with: req) { [weak self] data, response, err in
            let target = self
            let errText = err?.localizedDescription
            let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
            Task { @MainActor in
                guard let vm = target else { return }
                if let errText = errText {
                    vm.connected = false
                    vm.statusMessage = "Backend offline (\(errText))"
                    return
                }
                if statusCode == 401 {
                    vm.token = Self.loadToken()
                    vm.connected = false
                    vm.statusMessage = "Helper token mismatch — check instance/.helper_token"
                    return
                }
                guard statusCode == 200, let data = data,
                      let decoded = try? JSONDecoder().decode(PendingResponse.self, from: data) else {
                    vm.connected = false
                    vm.statusMessage = "HTTP \(statusCode) from backend"
                    return
                }

                vm.connected = true
                vm.monitoringActive = decoded.monitoring_active ?? false
                vm.activeTarget = decoded.active_target
                vm.latestScore = decoded.latest_score ?? 0
                vm.latestLevel = decoded.latest_level ?? "Normal"
                vm.pendingAlerts = decoded.alerts
                vm.bulkWarning = decoded.bulk_warning
                vm.statusMessage = "Connected to \(vm.backendURL)"

                // Deliver native notifications for un-notified High Risk alerts (once per ID)
                for alert in decoded.alerts where alert.level == "High Risk"
                    && !vm.deliveredAlertIDs.contains(alert.id)
                    && !vm.inFlightAlertIDs.contains(alert.id) {
                    vm.inFlightAlertIDs.insert(alert.id)
                    let title = "RD-EWS: High Risk Activity Detected"
                    let body = "Risk Score \(alert.score)/100. \(String(alert.reason.prefix(120)))"
                    let alertIdVal = alert.id
                    DispatchQueue.global(qos: .userInitiated).async {
                        let (sent, payload) = NativeBridge.sendNotification(title: title, body: body, alertId: String(alertIdVal))
                        let permStr = (payload["permission"] as? String) ?? "unknown"
                        let reasonStr = (payload["reason"] as? String) ?? ""
                        Task { @MainActor in
                            vm.inFlightAlertIDs.remove(alertIdVal)
                            if sent || permStr == "denied" {
                                vm.deliveredAlertIDs.insert(alertIdVal)
                            }
                            if !sent {
                                vm.statusMessage = "Notification \(permStr): \(reasonStr)"
                            }
                            vm.markNotified(alertId: alertIdVal, sent: sent, permission: permStr, reason: reasonStr)
                        }
                    }
                }
            }
        }.resume()
    }

    func sendTestNotification() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let target = self
            let (sent, payload) = NativeBridge.sendNotification(
                title: "RD-EWS: Notification Check",
                body: "Native macOS notifications are configured and working on this Mac.",
                alertId: "test-\(Int(Date().timeIntervalSince1970))"
            )
            let permStr = (payload["permission"] as? String) ?? "unknown"
            let reasonStr = (payload["reason"] as? String) ?? ""
            Task { @MainActor in
                guard let vm = target else { return }
                vm.notificationPermission = permStr
                vm.statusMessage = sent ? "Test notification delivered." : "Notification \(permStr): \(reasonStr)"
                vm.postHelperStatus()
            }
        }
    }

    func markNotified(alertId: Int, sent: Bool, permission: String, reason: String) {
        let body: [String: Any] = ["sent": sent, "permission_status": permission, "reason": reason]
        guard let req = authorizedRequest(path: "/api/helper/alerts/\(alertId)/notified", method: "POST", body: body) else { return }
        URLSession.shared.dataTask(with: req) { _, _, _ in }.resume()
    }

    func triggerTouchIDForAlert(alertId: Int?) {
        NSApplication.shared.activate(ignoringOtherApps: true)
        let reason = "Acknowledge bulk file activity detected by RD-EWS on this Mac"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let target = self
            let (ok, payload) = NativeBridge.evaluateTouchID(reason: reason)
            let status = (payload["status"] as? String) ?? (ok ? "acknowledged" : "failed")
            let detail = (payload["reason"] as? String) ?? ""
            Task { @MainActor in
                guard let vm = target else { return }
                vm.statusMessage = ok ? "Touch ID confirmed." : "Touch ID \(status): \(detail)"

                if let aid = alertId {
                    let body: [String: Any] = [
                        "success": ok,
                        "status": status,
                        "method": "touch_id",
                        "detail": detail,
                    ]
                    if let req = vm.authorizedRequest(path: "/api/helper/alerts/\(aid)/touchid-result", method: "POST", body: body) {
                        URLSession.shared.dataTask(with: req) { _, _, _ in
                            Task { @MainActor in vm.pollBackend() }
                        }.resume()
                    }
                }
            }
        }
    }
}

// MARK: - SwiftUI Menu Bar View

struct HelperMenuView: View {
    @ObservedObject var vm: HelperViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("RD-EWS Mac Helper")
                    .font(.headline)
                Spacer()
                Text(vm.connected ? "Connected" : "Disconnected")
                    .font(.caption)
                    .foregroundColor(vm.connected ? .green : .orange)
            }

            Divider()

            Group {
                HStack {
                    Text("Monitoring:")
                    Spacer()
                    Text(vm.monitoringActive ? "Active" : "Stopped")
                        .bold()
                        .foregroundColor(vm.monitoringActive ? .green : .secondary)
                }
                HStack {
                    Text("Live Threat:")
                    Spacer()
                    Text("\(vm.latestLevel) (\(vm.latestScore)/100)")
                        .bold()
                        .foregroundColor(vm.latestLevel == "High Risk" ? .red : (vm.latestLevel == "Suspicious" ? .yellow : .green))
                }
                HStack {
                    Text("Notifications:")
                    Spacer()
                    Text(vm.notificationPermission)
                        .foregroundColor(vm.notificationPermission == "authorized" ? .green : .orange)
                }
                HStack {
                    Text("Touch ID:")
                    Spacer()
                    Text(vm.touchIDAvailable ? "Available" : "Unavailable")
                        .foregroundColor(vm.touchIDAvailable ? .green : .secondary)
                }
            }
            .font(.subheadline)

            if vm.monitoringActive, let bulk = vm.bulkWarning, bulk.active {
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    Text("Bulk File Burst Detected")
                        .font(.subheadline).bold().foregroundColor(.orange)
                    if let target = vm.activeTarget {
                        Text("Target: \(target)")
                            .font(.caption2).foregroundColor(.secondary).lineLimit(1)
                    }
                    Text("Count: \(bulk.event_count ?? 0) ops in \(bulk.time_window_seconds ?? 10)s (\(bulk.risk_level ?? "Normal"))")
                        .font(.caption)
                    Text("Post-detection notice: file changes occurred before detection.")
                        .font(.caption2).foregroundColor(.secondary)
                    Button("Verify with Touch ID") {
                        vm.triggerTouchIDForAlert(alertId: bulk.alert_id)
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            if vm.notificationPermission == "not_determined" {
                Button("Allow macOS Notifications") {
                    NSApplication.shared.activate(ignoringOtherApps: true)
                    vm.requestNotificationPermissionOnStartup()
                }
                .font(.caption)
            } else if vm.notificationPermission == "denied" {
                Button("Open System Notification Settings") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
                        NSWorkspace.shared.open(url)
                    }
                }
                .font(.caption)
            }

            Divider()

            Text(vm.statusMessage)
                .font(.caption2)
                .foregroundColor(.secondary)
                .lineLimit(2)

            HStack {
                Button("Refresh") { vm.pollBackend() }
                Button("Test Notify") { vm.sendTestNotification() }
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 310)
    }
}

final class HelperAppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        UNUserNotificationCenter.current().delegate = self
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .list])
    }
}

struct RDEWSHelperApp: App {
    @NSApplicationDelegateAdaptor(HelperAppDelegate.self) var appDelegate
    @StateObject private var vm = HelperViewModel()

    var body: some Scene {
        MenuBarExtra("RD-EWS", systemImage: vm.latestLevel == "High Risk" ? "exclamationmark.shield.fill" : "shield.lefthalf.filled") {
            HelperMenuView(vm: vm)
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - Entry Point (Dual-Mode: GUI App or Synchronous CLI Trigger)

@main
struct EntryPoint {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--check-status") {
            let info = NativeBridge.checkStatus()
            print(NativeBridge.jsonString(info))
            exit(0)
        }
        if args.contains("--touchid") {
            let idx = args.firstIndex(of: "--touchid") ?? 0
            let reason = (idx + 1 < args.count) ? args[idx + 1] : "Acknowledge suspicious file activity detected by RD-EWS"
            let (ok, payload) = NativeBridge.evaluateTouchID(reason: reason)
            print(NativeBridge.jsonString(payload))
            exit(ok ? 0 : 1)
        }
        if args.contains("--notify") {
            let idx = args.firstIndex(of: "--notify") ?? 0
            let title   = (idx + 1 < args.count) ? args[idx + 1] : "RD-EWS Security Warning"
            let body    = (idx + 2 < args.count) ? args[idx + 2] : "High-risk ransomware-like activity detected."
            let alertId = (idx + 3 < args.count) ? args[idx + 3] : ""
            let (ok, payload) = NativeBridge.sendNotification(title: title, body: body, alertId: alertId)
            print(NativeBridge.jsonString(payload))
            exit(ok ? 0 : 1)
        }

        // Default GUI MenuBar app mode
        RDEWSHelperApp.main()
    }
}
