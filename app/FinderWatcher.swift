import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import QuartzCore
import SwiftUI

private final class FloatingCompanionPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

private final class FirstMouseHostingView<Content: View>: NSHostingView<Content> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}

private final class CompanionAnimationState: ObservableObject {
    @Published var phase: Int = 0 // 0 = hidden-before-enter, 1 = visible, 2 = exiting
}

/// Watches Finder via instant AXObserver notifications (plus fallback poll) for
/// "The item “X” can’t be moved to the Trash because it’s open."
/// and displays a native frosted-glass "Quit & Delete" card directly below Finder's alert.
@MainActor
final class FinderOpenAppWatcher {
    private weak var store: MacSweepStore?
    private var pollTimer: DispatchSourceTimer?
    private var visibleWatchTimer: DispatchSourceTimer?
    private var appActivateObserver: NSObjectProtocol?
    private var finderObserver: AXObserver?
    private var observedFinderPID: pid_t = 0
    private var observedAlertWindow: AXUIElement?
    private var panel: FloatingCompanionPanel?
    private var animState: CompanionAnimationState?
    private var currentAppName: String?
    private var currentAlertWindow: AXUIElement?
    private var dismissedAlertKey: String?
    private var lastLoggedTrusted: Bool?
    private var isHiding: Bool = false

    init(store: MacSweepStore? = nil) {
        self.store = store
    }

    static func isAccessibilityGranted() -> Bool {
        AXIsProcessTrusted()
    }

    static func requestAccessibilityPermission() {
        let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        let options = [key: true] as CFDictionary
        _ = AXIsProcessTrustedWithOptions(options)
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }

    func start() {
        stop()
        attachFinderObserverIfNeeded()
        appActivateObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            let isFinder = app?.bundleIdentifier == "com.apple.finder"
            Task { @MainActor [weak self] in
                self?.handleFrontmostAppChanged(isFinder: isFinder)
            }
        }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + .milliseconds(150), repeating: .milliseconds(250))
        timer.setEventHandler { [weak self] in
            self?.checkNowAsync()
        }
        timer.resume()
        pollTimer = timer
    }

    func stop() {
        pollTimer?.cancel()
        pollTimer = nil
        visibleWatchTimer?.cancel()
        visibleWatchTimer = nil
        if let obs = appActivateObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
            appActivateObserver = nil
        }
        detachFinderObserver()
        hidePanel(animated: false)
    }

    deinit {
        pollTimer?.cancel()
        visibleWatchTimer?.cancel()
        if let obs = appActivateObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
        if let obs = finderObserver {
            CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(obs), .defaultMode)
        }
    }

    private func handleFrontmostAppChanged(isFinder: Bool) {
        guard let p = panel, !isHiding else { return }
        if isFinder {
            p.orderFrontRegardless()
        } else {
            p.orderOut(nil)
        }
    }

    private func attachFinderObserverIfNeeded() {
        guard AXIsProcessTrusted() else { return }
        guard let finder = NSWorkspace.shared.runningApplications.first(where: { $0.bundleIdentifier == "com.apple.finder" }) else {
            return
        }
        if finderObserver != nil && observedFinderPID == finder.processIdentifier {
            return
        }
        detachFinderObserver()

        var observer: AXObserver?
        let callback: AXObserverCallback = { _, element, notification, refcon in
            guard let refcon else { return }
            let watcher = Unmanaged<FinderOpenAppWatcher>.fromOpaque(refcon).takeUnretainedValue()
            let notifName = notification as String
            if notifName == (kAXWindowCreatedNotification as String) || notifName == (kAXFocusedWindowChangedNotification as String) {
                watcher.checkElementImmediately(element)
            } else {
                watcher.checkNowAsync()
            }
        }
        guard AXObserverCreate(finder.processIdentifier, callback, &observer) == .success,
              let obs = observer
        else {
            return
        }

        let finderEl = AXUIElementCreateApplication(finder.processIdentifier)
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let notifications = [
            kAXWindowCreatedNotification,
            kAXFocusedWindowChangedNotification,
            kAXUIElementDestroyedNotification,
        ]
        for notif in notifications {
            AXObserverAddNotification(obs, finderEl, notif as CFString, refcon)
        }
        CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(obs), .defaultMode)
        finderObserver = obs
        observedFinderPID = finder.processIdentifier
    }

    private func detachFinderObserver() {
        if let obs = finderObserver {
            if let win = observedAlertWindow {
                AXObserverRemoveNotification(obs, win, kAXUIElementDestroyedNotification as CFString)
                observedAlertWindow = nil
            }
            CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(obs), .defaultMode)
            finderObserver = nil
            observedFinderPID = 0
        }
    }

    private func watchAlertWindowDestruction(_ alertWindow: AXUIElement) {
        if let obs = finderObserver {
            if let prev = observedAlertWindow {
                AXObserverRemoveNotification(obs, prev, kAXUIElementDestroyedNotification as CFString)
            }
            let refcon = Unmanaged.passUnretained(self).toOpaque()
            AXObserverAddNotification(obs, alertWindow, kAXUIElementDestroyedNotification as CFString, refcon)
            observedAlertWindow = alertWindow
        }

        // Fast 40ms liveness check while the popup is visible (~0.05ms per tick) so exit is immediate.
        visibleWatchTimer?.cancel()
        let win = alertWindow
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInteractive))
        timer.schedule(deadline: .now() + .milliseconds(40), repeating: .milliseconds(40))
        timer.setEventHandler { [weak self] in
            var posVal: CFTypeRef?
            let alive = AXUIElementCopyAttributeValue(win, kAXPositionAttribute as CFString, &posVal) == .success
            if !alive {
                Task { @MainActor [weak self] in
                    self?.visibleWatchTimer?.cancel()
                    self?.visibleWatchTimer = nil
                    self?.dismissedAlertKey = nil
                    if self?.panel != nil && self?.isHiding == false {
                        self?.hidePanel(animated: true)
                    }
                }
            }
        }
        timer.resume()
        visibleWatchTimer = timer
    }

    nonisolated private func checkElementImmediately(_ element: AXUIElement) {
        if let alert = Self.matchAlert(in: element, fallbackWindow: element) {
            Task { @MainActor [weak self] in
                self?.handleTick(trusted: true, detected: alert)
            }
            return
        }
        checkNowAsync()
    }

    nonisolated private func checkNowAsync() {
        DispatchQueue.global(qos: .userInteractive).async { [weak self] in
            let trusted = AXIsProcessTrusted()
            let detected = trusted ? Self.detectOpenAppAlert() : nil
            Task { @MainActor [weak self] in
                self?.handleTick(trusted: trusted, detected: detected)
            }
        }
    }

    struct DetectedAlert: @unchecked Sendable {
        let appName: String
        let frame: CGRect
        let window: AXUIElement
        let key: String
    }

    /// Scans Finder, system UI agents, and any process currently showing a small/modal window on screen.
    nonisolated static func detectOpenAppAlert(ownPID: pid_t = ProcessInfo.processInfo.processIdentifier) -> DetectedAlert? {
        var candidatePIDs: [pid_t] = []
        var seenPIDs: Set<pid_t> = [ownPID]

        func addPID(_ pid: pid_t) {
            if pid > 0 && !seenPIDs.contains(pid) {
                seenPIDs.insert(pid)
                candidatePIDs.append(pid)
            }
        }

        let priorityBundles: Set<String> = [
            "com.apple.finder",
            "com.apple.coreservices.uiagent",
            "com.apple.UserNotificationCenter",
        ]
        for app in NSWorkspace.shared.runningApplications {
            if let bid = app.bundleIdentifier, priorityBundles.contains(bid) {
                addPID(app.processIdentifier)
            }
        }
        if let front = NSWorkspace.shared.frontmostApplication {
            addPID(front.processIdentifier)
        }

        if let cgList = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] {
            for info in cgList {
                guard let pidNum = info[kCGWindowOwnerPID as String] as? Int32 else { continue }
                let layer = info[kCGWindowLayer as String] as? Int ?? 0
                let bounds = info[kCGWindowBounds as String] as? [String: Any]
                let width = (bounds?["Width"] as? Double) ?? 0
                let height = (bounds?["Height"] as? Double) ?? 0
                let isDialogSized = width >= 150 && width <= 720 && height >= 80 && height <= 520
                if layer >= 3 || isDialogSized {
                    addPID(pidNum)
                }
            }
        }

        for pid in candidatePIDs {
            let appEl = AXUIElementCreateApplication(pid)
            var candidateWindows: [AXUIElement] = []

            var focusedVal: CFTypeRef?
            if AXUIElementCopyAttributeValue(appEl, kAXFocusedWindowAttribute as CFString, &focusedVal) == .success,
               let focusedWin = focusedVal {
                candidateWindows.append(focusedWin as! AXUIElement)
            }

            var windowsVal: CFTypeRef?
            if AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute as CFString, &windowsVal) == .success,
               let windows = windowsVal as? [AXUIElement] {
                candidateWindows.append(contentsOf: windows)
            }

            for win in candidateWindows {
                var sheetsVal: CFTypeRef?
                if AXUIElementCopyAttributeValue(win, "AXSheets" as CFString, &sheetsVal) == .success,
                   let sheets = sheetsVal as? [AXUIElement] {
                    for sheet in sheets {
                        if let alert = matchAlert(in: sheet, fallbackWindow: win) {
                            return alert
                        }
                    }
                }

                if let frame = windowFrame(of: win), frame.width > 820 && frame.height > 550 {
                    continue
                }
                if let alert = matchAlert(in: win, fallbackWindow: win) {
                    return alert
                }
            }
        }
        return nil
    }

    private nonisolated static func matchAlert(in element: AXUIElement, fallbackWindow: AXUIElement) -> DetectedAlert? {
        let texts = collectTexts(from: element, maxDepth: 10)
        for text in texts {
            if let appName = extractOpenAppName(from: text) {
                guard let frame = windowFrame(of: element) ?? windowFrame(of: fallbackWindow) else {
                    continue
                }
                let key = "\(appName)@\(Int(frame.origin.x)),\(Int(frame.origin.y))"
                return DetectedAlert(appName: appName, frame: frame, window: element, key: key)
            }
        }
        return nil
    }

    private nonisolated static func collectTexts(from element: AXUIElement, maxDepth: Int) -> [String] {
        guard maxDepth >= 0 else { return [] }
        var results: [String] = []

        for attr in [kAXValueAttribute, kAXTitleAttribute, kAXDescriptionAttribute] {
            var val: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, attr as CFString, &val) == .success,
               let str = val as? String, str.count >= 12 {
                results.append(str)
            }
        }

        var childrenVal: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenVal) == .success,
           let children = childrenVal as? [AXUIElement] {
            for child in children {
                results.append(contentsOf: collectTexts(from: child, maxDepth: maxDepth - 1))
            }
        }
        return results
    }

    nonisolated static func extractOpenAppName(from rawText: String) -> String? {
        let normalized = rawText
            .replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let patterns = [
            #"The item [“"](.+?)[”"] can[’']t be moved to the Trash because it[’']s open"#,
            #"[“"](.+?)[”"] can[’']t be moved to the Trash because it[’']s open"#,
            #"because the item [“"](.+?)[”"] is in use"#,
        ]
        for pattern in patterns {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
                continue
            }
            let range = NSRange(normalized.startIndex..<normalized.endIndex, in: normalized)
            if let match = regex.firstMatch(in: normalized, options: [], range: range),
               let nameRange = Range(match.range(at: 1), in: normalized) {
                let name = String(normalized[nameRange]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !name.isEmpty {
                    return name
                }
            }
        }
        return nil
    }

    private nonisolated static func windowFrame(of window: AXUIElement) -> CGRect? {
        var posVal: CFTypeRef?
        var sizeVal: CFTypeRef?
        guard AXUIElementCopyAttributeValue(window, kAXPositionAttribute as CFString, &posVal) == .success,
              AXUIElementCopyAttributeValue(window, kAXSizeAttribute as CFString, &sizeVal) == .success,
              let posAX = posVal, let sizeAX = sizeVal
        else {
            return nil
        }
        var pos = CGPoint.zero
        var size = CGSize.zero
        guard AXValueGetValue(posAX as! AXValue, .cgPoint, &pos),
              AXValueGetValue(sizeAX as! AXValue, .cgSize, &size),
              size.width > 50, size.height > 30
        else {
            return nil
        }
        return CGRect(origin: pos, size: size)
    }

    private func handleTick(trusted: Bool, detected: DetectedAlert?) {
        if store?.accessibilityGranted != trusted {
            store?.accessibilityGranted = trusted
        }
        if lastLoggedTrusted != trusted {
            lastLoggedTrusted = trusted
            Self.appendDiagnosticLog("accessibility_trusted=\(trusted)")
        }
        if trusted {
            attachFinderObserverIfNeeded()
        }

        guard let alert = detected else {
            dismissedAlertKey = nil
            if panel != nil && !isHiding {
                hidePanel(animated: true)
            }
            return
        }
        if dismissedAlertKey == alert.key {
            return
        }
        let finderIsFront = NSWorkspace.shared.frontmostApplication?.bundleIdentifier == "com.apple.finder"
        currentAlertWindow = alert.window
        if currentAppName != alert.appName || panel == nil || isHiding {
            Self.appendDiagnosticLog("detected_open_app_alert=\(alert.appName) frame=\(alert.frame)")
            showPanel(appName: alert.appName, finderAXFrame: alert.frame, alertKey: alert.key, visibleImmediately: finderIsFront)
            watchAlertWindowDestruction(alert.window)
        } else {
            repositionPanel(finderAXFrame: alert.frame)
            if finderIsFront && panel?.isVisible == false {
                panel?.orderFrontRegardless()
            } else if !finderIsFront && panel?.isVisible == true {
                panel?.orderOut(nil)
            }
        }
    }

    func showPanel(
        appName: String,
        finderAXFrame: CGRect,
        alertKey: String,
        visibleImmediately: Bool = true,
        onTrigger: (() -> Void)? = nil
    ) {
        hidePanel(animated: false)
        currentAppName = appName
        isHiding = false

        let state = CompanionAnimationState()
        self.animState = state

        let contentView = QuitAndDeleteCompanionView(
            appName: appName,
            animState: state,
            onQuitAndDelete: { [weak self] in
                guard let self else { return }
                self.dismissedAlertKey = alertKey
                self.dismissFinderAlert()
                self.hidePanel(animated: true)
                if let onTrigger {
                    onTrigger()
                } else {
                    Task { @MainActor in
                        await self.store?.forceQuitAndDeleteApp(named: appName)
                    }
                }
            }
        )

        let hosting = FirstMouseHostingView(rootView: contentView)
        let panelWidth = max(finderAXFrame.width, 260)
        let panelHeight: CGFloat = 54

        let p = FloatingCompanionPanel(
            contentRect: NSRect(x: 0, y: 0, width: panelWidth, height: panelHeight),
            styleMask: [.nonactivatingPanel, .borderless],
            backing: .buffered,
            defer: false
        )
        p.isFloatingPanel = true
        p.level = .floating
        p.backgroundColor = .clear
        p.isOpaque = false
        p.hasShadow = false
        p.hidesOnDeactivate = false
        // Native macOS alertPanel animation: identical small -> overshoot -> bounce-back curve as Finder's NSAlert.
        p.animationBehavior = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion ? .none : .alertPanel
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        p.contentView = hosting
        p.alphaValue = 1
        state.phase = 1

        self.panel = p
        repositionPanel(finderAXFrame: finderAXFrame)
        if visibleImmediately {
            p.orderFrontRegardless()
        }
    }

    private func repositionPanel(finderAXFrame: CGRect) {
        guard let p = panel else { return }
        let primaryHeight = NSScreen.screens.first?.frame.height ?? NSScreen.main?.frame.height ?? 900
        let panelSize = p.frame.size
        let x = finderAXFrame.origin.x + (finderAXFrame.width - panelSize.width) / 2.0
        let finderBottomAppKit = primaryHeight - (finderAXFrame.origin.y + finderAXFrame.height)
        let y = max(12, finderBottomAppKit - panelSize.height - 10)
        p.setFrame(NSRect(x: x, y: y, width: panelSize.width, height: panelSize.height), display: true)
    }

    func dismissFinderAlert() {
        guard let win = currentAlertWindow else { return }
        if let okButton = Self.findButton(in: win, titles: ["OK", "Cancel"], maxDepth: 8) {
            AXUIElementPerformAction(okButton, kAXPressAction as CFString)
        }
    }

    nonisolated static func findButton(in element: AXUIElement, titles: [String], maxDepth: Int) -> AXUIElement? {
        guard maxDepth >= 0 else { return nil }
        var roleVal: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &roleVal) == .success,
           let role = roleVal as? String,
           role == (kAXButtonRole as String) {
            var titleVal: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, kAXTitleAttribute as CFString, &titleVal) == .success,
               let title = titleVal as? String,
               titles.contains(title) {
                return element
            }
        }
        var childrenVal: CFTypeRef?
        if AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &childrenVal) == .success,
           let children = childrenVal as? [AXUIElement] {
            for child in children {
                if let found = findButton(in: child, titles: titles, maxDepth: maxDepth - 1) {
                    return found
                }
            }
        }
        return nil
    }

    func hidePanel(animated: Bool = false) {
        visibleWatchTimer?.cancel()
        visibleWatchTimer = nil
        if let obs = finderObserver, let win = observedAlertWindow {
            AXObserverRemoveNotification(obs, win, kAXUIElementDestroyedNotification as CFString)
            observedAlertWindow = nil
        }

        guard let p = panel else {
            currentAppName = nil
            currentAlertWindow = nil
            animState = nil
            isHiding = false
            return
        }

        let reduceMotion = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        // Let WindowServer composite the glass exit natively so NSGlassEffectView never glitches or lags behind text.
        p.animationBehavior = (!animated || reduceMotion) ? .none : .utilityWindow
        p.orderOut(nil)
        panel = nil
        animState = nil
        currentAppName = nil
        currentAlertWindow = nil
        isHiding = false
    }

    private static func appendDiagnosticLog(_ line: String) {
        let logURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".local/state/macsweep/finder_watcher.log")
        let entry = "\(ISO8601DateFormatter().string(from: Date())) \(line)\n"
        if let data = entry.data(using: .utf8) {
            if FileManager.default.fileExists(atPath: logURL.path),
               let handle = try? FileHandle(forWritingTo: logURL) {
                handle.seekToEndOfFile()
                handle.write(data)
                try? handle.close()
            } else {
                try? data.write(to: logURL)
            }
        }
    }
}

private struct QuitAndDeleteCompanionView: View {
    let appName: String
    @ObservedObject var animState: CompanionAnimationState
    let onQuitAndDelete: () -> Void

    var body: some View {
        cardContent
            .accessibilityLabel("Quit and delete \(appName)")
    }

    @ViewBuilder
    private var cardContent: some View {
        let button = Button(role: .destructive, action: onQuitAndDelete) {
            Text("Quit & Delete")
                .foregroundStyle(Color(nsColor: .systemRed))
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .controlSize(.large)
        .padding(12)

        if #available(macOS 26.0, *) {
            button
                .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 22, style: .continuous))
        } else {
            button
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .stroke(Color.primary.opacity(0.14), lineWidth: 0.75)
                )
        }
    }
}
