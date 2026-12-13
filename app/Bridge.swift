import AppKit
import Foundation
import SwiftUI
import UserNotifications

struct AICommandHistoryEntry: Identifiable {
    let id = UUID()
    let prompt: String
    let model: String
    let appliedCount: Int
    let runId: String?
    let skipped: [String]
    let timestamp: Date
}

struct CommandResultPayload: Codable {
    let model: String?
    let runId: String?
    let appliedCount: Int?
    let skipped: [String]?
    let error: String?

    enum CodingKeys: String, CodingKey {
        case model, skipped, error
        case runId = "run_id"
        case appliedCount = "applied_count"
    }
}

struct CLIResult {
    let exitCode: Int32
    let stdout: Data
    let stderr: String
}

struct CheckAppsPayload: Codable {
    let removedApps: [String]
    let cleanedCount: Int
    let cleanedBytes: Int64
    let notified: Bool

    enum CodingKeys: String, CodingKey {
        case removedApps = "removed_apps"
        case cleanedCount = "cleaned_count"
        case cleanedBytes = "cleaned_bytes"
        case notified
    }
}

private final class ProcessRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var active: [Process] = []

    func register(_ proc: Process) {
        lock.lock()
        active.append(proc)
        lock.unlock()
    }

    func unregister(_ proc: Process) {
        lock.lock()
        active.removeAll { $0 === proc }
        lock.unlock()
    }

    func terminateAll() {
        lock.lock()
        let procs = active
        active.removeAll()
        lock.unlock()
        for proc in procs where proc.isRunning {
            proc.terminate()
        }
    }
}

private final class NotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}

private final class BackgroundPoller: @unchecked Sendable {
    private var timer: DispatchSourceTimer?

    func start(intervalSeconds: Int, onTick: @escaping @Sendable () -> Void) {
        stop()
        let source = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        source.schedule(deadline: .now() + .seconds(intervalSeconds), repeating: .seconds(intervalSeconds))
        source.setEventHandler(handler: onTick)
        source.resume()
        timer = source
    }

    func stop() {
        timer?.cancel()
        timer = nil
    }

    deinit {
        stop()
    }
}

private final class AppFolderWatcher: @unchecked Sendable {
    private var sources: [DispatchSourceFileSystemObject] = []
    private var debounceWork: DispatchWorkItem?
    private let queue = DispatchQueue(label: "com.macsweep.appwatcher")

    func start(paths: [String], onChange: @escaping @Sendable () -> Void) {
        stop()
        for path in paths {
            let fd = open(path, O_EVTONLY)
            guard fd >= 0 else { continue }
            let source = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: fd,
                eventMask: [.write, .delete, .rename],
                queue: queue
            )
            source.setEventHandler { [weak self] in
                self?.debounceWork?.cancel()
                let work = DispatchWorkItem { onChange() }
                self?.debounceWork = work
                self?.queue.asyncAfter(deadline: .now() + 8.0, execute: work)
            }
            source.setCancelHandler {
                close(fd)
            }
            source.resume()
            sources.append(source)
        }
    }

    func stop() {
        debounceWork?.cancel()
        debounceWork = nil
        for source in sources {
            source.cancel()
        }
        sources.removeAll()
    }

    deinit {
        stop()
    }
}

@MainActor
final class MacSweepStore: ObservableObject {
    @Published var scanResult: ScanPayload?
    @Published var history: HistoryPayload?
    @Published var status: StatusPayload?
    @Published var adviceByPath: [String: AdviceItem] = [:]
    @Published var aiCommandHistory: [AICommandHistoryEntry] = []
    @Published var chats: [ChatConversation] = []
    @Published var activeChatId: String?
    @Published var isChatting: Bool = false
    @Published var pendingUserMessage: String?
    @Published var lastAdvisorModel: String = ""

    @Published var isBusy: Bool = false
    @Published var busyLabel: String = ""
    @Published var isAdvising: Bool = false
    @Published var bannerMessage: String?
    @Published var bannerIsError: Bool = false
    @Published var bannerUndoRunId: String?
    @Published var accessibilityGranted: Bool = FinderOpenAppWatcher.isAccessibilityGranted()

    private let decoder = JSONDecoder()
    private let processRegistry = ProcessRegistry()
    private let appWatcher = AppFolderWatcher()
    private let backgroundPoller = BackgroundPoller()
    private let notificationDelegate = NotificationDelegate()
    private var finderWatcher: FinderOpenAppWatcher?
    private var notifiedReviewFingerprints: Set<String> = []
    private var terminateObserver: NSObjectProtocol?

    init() {
        let registry = processRegistry
        let watcher = appWatcher
        let poller = backgroundPoller
        UNUserNotificationCenter.current().delegate = notificationDelegate
        let fw = FinderOpenAppWatcher(store: self)
        self.finderWatcher = fw
        fw.start()
        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { _ in
            poller.stop()
            watcher.stop()
            registry.terminateAll()
            Task { @MainActor in fw.stop() }
        }
        startAppFolderWatcher()
        startBackgroundPoller()
        requestNotificationPermission()
    }

    private func requestNotificationPermission() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func postMacNotification(title: String = "MacSweep", body: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if error != nil {
                DispatchQueue.global(qos: .utility).async {
                    let proc = Process()
                    proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                    proc.arguments = [
                        "-e", "on run argv",
                        "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                        "-e", "end run",
                        title,
                        body,
                    ]
                    try? proc.run()
                }
            }
        }
    }

    deinit {
        backgroundPoller.stop()
        appWatcher.stop()
        if let observer = terminateObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    var safeJunkCount: Int { scanResult?.safeJunk.count ?? 0 }
    var organizeCount: Int { scanResult?.organize.count ?? 0 }
    var reviewCount: Int { scanResult?.review.count ?? 0 }
    var safeJunkBytes: Int64 {
        (scanResult?.safeJunk ?? []).reduce(0) { $0 + $1.sizeBytes }
    }
    var restorableRunCount: Int {
        (history?.runs ?? []).filter { $0.restorableCount > 0 }.count
    }

    private func startBackgroundPoller() {
        backgroundPoller.start(intervalSeconds: 300) { [weak self] in
            Task { @MainActor [weak self] in
                await self?.backgroundTick()
            }
        }
    }

    private func backgroundTick() async {
        guard !isBusy else { return }
        await checkDeletedAppsNow()
        await reloadScanQuietly()
        await autoCleanSafeJunkIfNeeded()
        notifyForNewReviewItemsIfNeeded()
    }

    func autoCleanSafeJunkIfNeeded() async {
        guard !isBusy, let scan = scanResult else { return }
        let junkCount = scan.safeJunk.count
        let orgCount = scan.organize.count
        guard junkCount > 0 || orgCount > 0 else { return }
        let totalBytes = scan.safeJunk.reduce(Int64(0)) { $0 + $1.sizeBytes }

        isBusy = true
        busyLabel = "Auto-cleaning safe junk..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["clean", "--apply", "--json"])
        guard res.exitCode == 0 else { return }

        let summary = junkCount > 0
            ? "Auto-cleaned \(formatBytes(totalBytes)) (\(junkCount) item\(junkCount == 1 ? "" : "s")). Undoable for 14 days."
            : "Auto-organized \(orgCount) Download\(orgCount == 1 ? "" : "s") file\(orgCount == 1 ? "" : "s"). Undoable for 14 days."
        self.bannerIsError = false
        self.bannerMessage = summary
        await refreshStatusAndHistory()
        self.bannerUndoRunId = self.history?.runs.first(where: { $0.restorableCount > 0 })?.runId
        postMacNotification(body: summary)
        await reloadScanQuietly()
    }

    private func notifyForNewReviewItemsIfNeeded() {
        guard let review = scanResult?.review, !review.isEmpty else { return }
        let fresh = review.filter { !notifiedReviewFingerprints.contains($0.fingerprint) }
        guard !fresh.isEmpty else { return }
        for item in fresh {
            notifiedReviewFingerprints.insert(item.fingerprint)
        }
        // Only send a banner when the main window is not frontmost so we don't interrupt active triage.
        guard !NSApp.isActive else { return }
        let total = formatBytes(fresh.reduce(0) { $0 + $1.sizeBytes })
        postMacNotification(
            body: "\(fresh.count) item(s) (\(total)) waiting for your decision in MacSweep."
        )
    }

    private func startAppFolderWatcher() {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let watchDirs = ["/Applications", "\(home)/Applications"].filter {
            FileManager.default.fileExists(atPath: $0)
        }
        appWatcher.start(paths: watchDirs) { [weak self] in
            Task { @MainActor [weak self] in
                await self?.checkDeletedAppsNow()
            }
        }
    }

    func checkDeletedAppsNow() async {
        let res = await runCLI(["check-apps", "--grace", "0", "--json"])
        guard res.exitCode == 0,
              let payload = try? decoder.decode(CheckAppsPayload.self, from: res.stdout),
              !payload.removedApps.isEmpty
        else { return }

        let names = payload.removedApps.joined(separator: ", ")
        if payload.cleanedCount > 0 {
            postMacNotification(
                body: "Cleaned \(formatBytes(payload.cleanedBytes)) of leftovers from \(names). Open MacSweep to undo."
            )
        } else {
            postMacNotification(body: "Detected deleted app (\(names)). No leftover files were found.")
        }
        await refreshStatusAndHistory()
        await reloadScanQuietly()
    }

    func bootstrap() async {
        await refreshStatusAndHistory()
        await checkDeletedAppsNow()
        await runScan()
        await autoCleanSafeJunkIfNeeded()
    }

    func refreshStatusAndHistory() async {
        async let statusRes = runCLI(["status", "--json"])
        async let histRes = runCLI(["history", "--json"])
        async let chatsRes = runCLI(["chats", "--json"])
        let (s, h, c) = await (statusRes, histRes, chatsRes)

        if s.exitCode == 0, let decoded = try? decoder.decode(StatusPayload.self, from: s.stdout) {
            self.status = decoded
        }
        if h.exitCode == 0, let decoded = try? decoder.decode(HistoryPayload.self, from: h.stdout) {
            self.history = decoded
        }
        if c.exitCode == 0, let decoded = try? decoder.decode(ChatsListPayload.self, from: c.stdout) {
            self.chats = decoded.chats
            if activeChatId == nil, let first = decoded.chats.first {
                activeChatId = first.id
            }
        }
    }

    var activeChat: ChatConversation? {
        guard let id = activeChatId else { return nil }
        return chats.first { $0.id == id }
    }

    func startNewChat() {
        activeChatId = nil
    }

    func deleteChat(id: String) async {
        let res = await runCLI(["chats", "--delete", id, "--json"])
        if res.exitCode == 0, let decoded = try? decoder.decode(ChatsListPayload.self, from: res.stdout) {
            self.chats = decoded.chats
            if activeChatId == id {
                activeChatId = decoded.chats.first?.id
            }
        }
    }

    func sendChatMessage(_ text: String) async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isChatting else { return }
        isChatting = true
        pendingUserMessage = trimmed
        defer {
            isChatting = false
            pendingUserMessage = nil
        }

        var args = ["chat", "--message", trimmed, "--json"]
        if let cid = activeChatId {
            args.append(contentsOf: ["--chat-id", cid])
        }
        let res = await runCLI(args)
        if let decoded = try? decoder.decode(ChatTurnPayload.self, from: res.stdout) {
            if let err = decoded.error {
                showError(err)
                return
            }
            if let updated = decoded.chat {
                self.chats.removeAll { $0.id == updated.id }
                self.chats.insert(updated, at: 0)
                self.activeChatId = updated.id
            }
            if let count = decoded.appliedCount, count > 0 {
                postMacNotification(body: "MacSweep AI applied \(count) file change(s). Undoable anytime.")
                await refreshStatusAndHistory()
                await reloadScanQuietly()
            }
        } else {
            showError("Chat failed: \(errorText(res))")
        }
    }

    func runScan() async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Running Smart Scan..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["scan", "--json"])
        if res.exitCode == 0, let decoded = try? decoder.decode(ScanPayload.self, from: res.stdout) {
            self.scanResult = decoded
            self.bannerMessage = nil
            await refreshStatusAndHistory()
            if !decoded.review.isEmpty && !(status?.ollamaModels.isEmpty ?? true) {
                Task { await self.askOllama(forceRefresh: false, quiet: true) }
            }
        } else {
            showError("Scan failed: \(errorText(res))")
            await refreshStatusAndHistory()
        }
    }

    func cleanSafeJunk() async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Cleaning junk and tidying Downloads..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["clean", "--apply", "--json"])
        if res.exitCode == 0 {
            self.bannerMessage = nil
            postMacNotification(body: "Cleaned junk and organized Downloads. Everything stays undoable for 14 days.")
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Clean failed: \(errorText(res))")
        }
    }

    func uninstallSelectedApps(items: [FindingItem]) async {
        guard !items.isEmpty else { return }

        // Split writable user apps (silent recycle) from root-owned /Applications apps (ONE Finder Touch ID prompt).
        var removedItems: [FindingItem] = []
        var needsFinder: [FindingItem] = []

        for item in items {
            let appURL = URL(fileURLWithPath: item.path)
            let ok: Bool = await withCheckedContinuation { continuation in
                NSWorkspace.shared.recycle([appURL]) { _, error in
                    continuation.resume(returning: error == nil)
                }
            }
            if ok {
                removedItems.append(item)
            } else {
                needsFinder.append(item)
            }
        }

        if !needsFinder.isEmpty {
            let paths = needsFinder.map(\.path)
            let removedSet = await deleteBatchViaFinderPrompt(paths)
            for item in needsFinder where removedSet.contains(item.path) {
                removedItems.append(item)
            }
        }

        if removedItems.isEmpty {
            showError("Uninstall canceled or permission denied.")
            return
        }

        let removedIds = Set(removedItems.map(\.id))
        if let current = self.scanResult {
            let updated = ScanPayload(
                safeJunk: current.safeJunk,
                organize: current.organize,
                review: current.review.filter { !removedIds.contains($0.id) },
                warnings: current.warnings
            )
            withAnimation(.easeOut(duration: 0.22)) {
                self.scanResult = updated
            }
        }

        for item in removedItems {
            _ = await runCLI([
                "act",
                "--path", item.path,
                "--action", "clean_app_leftovers",
                "--rule", "unused_app",
                "--json",
            ])
            adviceByPath.removeValue(forKey: item.path)
        }

        self.bannerMessage = nil
        self.bannerUndoRunId = nil
        let names = removedItems.map(\.title).joined(separator: ", ")
        postMacNotification(body: "Moved \(removedItems.count) app(s) to Trash (\(names)) and cleaned leftover files.")
        await refreshStatusAndHistory()
    }

    func runAICommand(_ instruction: String) async {
        let trimmed = instruction.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isBusy else { return }
        isBusy = true
        busyLabel = "Running instruction with local AI..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["command", trimmed, "--json"])
        if let decoded = try? decoder.decode(CommandResultPayload.self, from: res.stdout) {
            if let err = decoded.error {
                showError(err)
                return
            }
            let count = decoded.appliedCount ?? 0
            let modelName = decoded.model ?? "local AI"
            self.bannerIsError = false
            self.bannerUndoRunId = decoded.runId
            self.aiCommandHistory.insert(
                AICommandHistoryEntry(
                    prompt: trimmed,
                    model: modelName,
                    appliedCount: count,
                    runId: decoded.runId,
                    skipped: decoded.skipped ?? [],
                    timestamp: Date()
                ),
                at: 0
            )
            if count > 0 {
                postMacNotification(body: "Done (\(modelName)): applied \(count) change(s). Undoable in MacSweep.")
            } else {
                postMacNotification(body: "No matching unprotected files changed (\(modelName)).")
            }
            self.bannerMessage = nil
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Command failed: \(errorText(res))")
        }
    }

    func uninstallUnusedApp(item: FindingItem) async {
        await uninstallSelectedApps(items: [item])
    }

    func actOnReview(item: FindingItem, action: String, snoozeDays: Int? = nil) async {
        if item.rule == "unused_app" && action == "trash" {
            await uninstallUnusedApp(item: item)
            return
        }

        // Optimistically animate the card out immediately so Review never freezes or grays out.
        let snapshot = self.scanResult
        removeReviewItemOptimistically(item)

        var args = [
            "act",
            "--path", item.path,
            "--action", action,
            "--title", item.title,
            "--rule", item.rule,
            "--fingerprint", item.fingerprint,
            "--json",
        ]
        if let days = snoozeDays, action == "snooze" {
            args.append(contentsOf: ["--days", "\(days)"])
        }
        if action == "move", let dest = item.suggestedDestination {
            args.append(contentsOf: ["--dest", dest])
        }
        if let label = item.launchdLabel, !label.isEmpty {
            args.append(contentsOf: ["--label", label])
        }

        let res = await runCLI(args)
        if res.exitCode == 0 {
            self.bannerMessage = nil
            adviceByPath.removeValue(forKey: item.path)
            await refreshStatusAndHistory()
        } else {
            // Roll back optimistic removal if backend rejected/failed.
            withAnimation(.easeOut(duration: 0.2)) {
                self.scanResult = snapshot
            }
            showError("Action failed for \(item.title): \(errorText(res))")
        }
    }

    func unsnoozeItem(_ item: SnoozedItem) async {
        let res = await runCLI([
            "act",
            "--path", item.path.isEmpty ? "/tmp/snoozed" : item.path,
            "--action", "unsnooze",
            "--fingerprint", item.fingerprint,
            "--json",
        ])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Brought \(item.title) back to Review."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Could not bring back \(item.title): \(errorText(res))")
        }
    }

    private func removeReviewItemOptimistically(_ item: FindingItem) {
        guard let current = self.scanResult else { return }
        let updated = ScanPayload(
            safeJunk: current.safeJunk,
            organize: current.organize,
            review: current.review.filter { $0.id != item.id },
            warnings: current.warnings
        )
        withAnimation(.easeOut(duration: 0.22)) {
            self.scanResult = updated
        }
    }

    private nonisolated func deleteBatchViaFinderPrompt(_ paths: [String]) async -> Set<String> {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                proc.arguments = [
                    "-e", "on run argv",
                    "-e", "set itemList to {}",
                    "-e", "repeat with p in argv",
                    "-e", "set end of itemList to (POSIX file p as alias)",
                    "-e", "end repeat",
                    "-e", "tell application \"Finder\" to delete itemList",
                    "-e", "end run",
                ] + paths
                proc.standardOutput = Pipe()
                proc.standardError = Pipe()
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    let gone = Set(paths.filter { !FileManager.default.fileExists(atPath: $0) })
                    continuation.resume(returning: gone)
                } catch {
                    continuation.resume(returning: [])
                }
            }
        }
    }

    func disableStartupAgent(_ agent: StartupAgentItem) async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Disabling \(agent.name)..."
        defer { isBusy = false; busyLabel = "" }

        let args = [
            "act",
            "--path", agent.path,
            "--action", "unload_and_trash",
            "--label", agent.label,
            "--rule", "dead_launch_agent",
            "--json",
        ]
        let res = await runCLI(args)
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Disabled startup item \(agent.name) (undoable in Undo & History)."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Could not disable \(agent.name): \(errorText(res))")
        }
    }

    func askOllama(forceRefresh: Bool = false, quiet: Bool = false) async {
        guard !isAdvising else { return }
        isAdvising = true
        defer { isAdvising = false }

        var args = ["advise", "--json"]
        if forceRefresh { args.append("--refresh") }

        let res = await runCLI(args)
        if let decoded = try? decoder.decode(AdvicePayload.self, from: res.stdout) {
            if let err = decoded.error {
                if !quiet { showError(err) }
                return
            }
            self.adviceByPath = decoded.advice
            let modelName = decoded.model ?? decoded.models.first ?? "local model"
            self.lastAdvisorModel = modelName
            if !quiet {
                self.bannerIsError = false
                self.bannerMessage = "Local AI (\(modelName)) updated explanations for \(decoded.advice.count) item(s)."
            }
        } else if !quiet {
            showError("Local AI advisor failed: \(errorText(res))")
        }
    }

    func undoLast() async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Restoring last run..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["undo", "--json"])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Restored items from the last run."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Undo failed: \(errorText(res))")
        }
    }

    func undoRun(runId: String) async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Restoring run..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["undo", "--run-id", runId, "--json"])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Restored all eligible items from that run."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Undo failed: \(errorText(res))")
        }
    }

    func undoItem(runId: String, src: String) async {
        guard !isBusy else { return }
        let name = URL(fileURLWithPath: src).lastPathComponent
        isBusy = true
        busyLabel = "Restoring \(name)..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["undo", "--run-id", runId, "--src", src, "--json"])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Restored \(name) back to \(shortenHomePath(src))."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Restore failed for \(name): \(errorText(res))")
        }
    }

    func purgeQuarantine(all: Bool) async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Moving recently cleaned items to macOS Trash..."
        defer { isBusy = false; busyLabel = "" }

        var args = ["purge", "--apply", "--json"]
        if all { args.append("--all") }
        let res = await runCLI(args)
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerUndoRunId = nil
            self.bannerMessage = "Moved removed items to Finder Trash. Empty Trash to free disk space now."
            await refreshStatusAndHistory()
        } else {
            showError("Move to Trash failed: \(errorText(res))")
        }
    }

    func emptyFinderTrash() async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Emptying Finder Trash..."
        defer { isBusy = false; busyLabel = "" }

        // Move any remaining MacSweep quarantine items to Finder Trash first, then empty Finder Trash.
        if (history?.quarantineBytes ?? 0) > 0 {
            _ = await runCLI(["purge", "--apply", "--all", "--json"])
        }

        let ok: Bool = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                proc.arguments = ["-e", "tell application \"Finder\" to empty trash"]
                proc.standardOutput = Pipe()
                proc.standardError = Pipe()
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    continuation.resume(returning: proc.terminationStatus == 0)
                } catch {
                    continuation.resume(returning: false)
                }
            }
        }

        if ok {
            self.bannerIsError = false
            self.bannerUndoRunId = nil
            self.bannerMessage = "Emptied Finder Trash."
            postMacNotification(body: "Emptied Finder Trash.")
            await refreshStatusAndHistory()
        } else {
            showError("Could not empty Finder Trash (check Finder permission or locked files).")
        }
    }

    func forceQuitAndDeleteApp(named appName: String) async {
        let lowerTarget = appName.lowercased()
        let strippedTarget = lowerTarget.hasSuffix(".app") ? String(lowerTarget.dropLast(4)) : lowerTarget

        // 1. Find running processes matching the app name and locate its bundle path.
        var bundlePath: String?
        let running = NSWorkspace.shared.runningApplications.filter { app in
            let loc = (app.localizedName ?? "").lowercased()
            let urlStem = (app.bundleURL?.deletingPathExtension().lastPathComponent ?? "").lowercased()
            return loc == strippedTarget || urlStem == strippedTarget
        }
        for app in running {
            if bundlePath == nil, let url = app.bundleURL, url.pathExtension.lowercased() == "app" {
                bundlePath = url.path
            }
            _ = app.terminate()
        }

        // Wait briefly for graceful quit, then force-terminate if still alive.
        if !running.isEmpty {
            try? await Task.sleep(nanoseconds: 900_000_000)
            for app in running where !app.isTerminated {
                _ = app.forceTerminate()
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }

        // 2. Fall back to standard Applications folders if bundleURL wasn't on the running process.
        if bundlePath == nil {
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            let fileName = appName.lowercased().hasSuffix(".app") ? appName : "\(appName).app"
            let candidates = ["/Applications/\(fileName)", "\(home)/Applications/\(fileName)"]
            bundlePath = candidates.first { FileManager.default.fileExists(atPath: $0) }
        }

        guard let resolvedPath = bundlePath, FileManager.default.fileExists(atPath: resolvedPath) else {
            postMacNotification(body: "Could not locate \(appName) to delete after quitting.")
            return
        }

        // 3. Move the .app to Trash (silent recycle first, then Finder Touch ID fallback for root-owned apps).
        let appURL = URL(fileURLWithPath: resolvedPath)
        var trashed: Bool = await withCheckedContinuation { continuation in
            NSWorkspace.shared.recycle([appURL]) { _, error in
                continuation.resume(returning: error == nil)
            }
        }
        if !trashed {
            let gone = await deleteBatchViaFinderPrompt([resolvedPath])
            trashed = gone.contains(resolvedPath)
        }

        guard trashed else {
            postMacNotification(body: "Could not move \(appName) to Trash.")
            return
        }

        // 4. Clean its Library + home leftovers automatically.
        _ = await runCLI([
            "act",
            "--path", resolvedPath,
            "--action", "clean_app_leftovers",
            "--rule", "unused_app",
            "--json",
        ])
        postMacNotification(body: "Quit and deleted \(appName) plus its leftover files.")
        await refreshStatusAndHistory()
        await reloadScanQuietly()
    }

    func setScheduleEnabled(_ enabled: Bool) async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = enabled ? "Enabling automatic upkeep..." : "Pausing automatic upkeep..."
        defer { isBusy = false; busyLabel = "" }

        let args = enabled ? ["schedule", "install", "--no-kickstart"] : ["schedule", "uninstall"]
        let res = await runCLI(args)
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = enabled ? "Automatic upkeep enabled." : "Automatic upkeep paused."
        } else {
            showError("Schedule update failed: \(errorText(res))")
        }
        await refreshStatusAndHistory()
    }

    func addKeepPath(_ path: String) async {
        let res = await runCLI(["keep", "add", path])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Protected \(shortenHomePath(path)) permanently."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Could not add protected path: \(errorText(res))")
        }
    }

    func removeKeepPath(_ path: String) async {
        let res = await runCLI(["keep", "remove", path])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Removed \(shortenHomePath(path)) from keep list."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Could not remove path: \(errorText(res))")
        }
    }

    func openOrPreview(_ path: String) {
        let url = URL(fileURLWithPath: path)
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else {
            revealInFinder(path)
            return
        }
        // Open regular files (videos, images, PDFs, scripts) directly; reveal apps/folders in Finder.
        if !isDir.boolValue && url.pathExtension.lowercased() != "app" {
            NSWorkspace.shared.open(url)
        } else {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        }
    }

    func revealInFinder(_ path: String) {
        let url = URL(fileURLWithPath: path)
        if FileManager.default.fileExists(atPath: path) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            let parent = url.deletingLastPathComponent()
            NSWorkspace.shared.open(parent)
        }
    }

    private func reloadScanQuietly() async {
        let res = await runCLI(["scan", "--json"])
        if res.exitCode == 0, let decoded = try? decoder.decode(ScanPayload.self, from: res.stdout) {
            self.scanResult = decoded
        }
    }

    private func showError(_ message: String) {
        self.bannerIsError = true
        self.bannerMessage = message
    }

    private func errorText(_ res: CLIResult) -> String {
        let err = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if !err.isEmpty { return err }
        let out = String(data: res.stdout, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return out.isEmpty ? "exit code \(res.exitCode)" : out
    }

    private nonisolated func runCLI(_ args: [String]) async -> CLIResult {
        let registry = await MainActor.run { self.processRegistry }
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let home = FileManager.default.homeDirectoryForCurrentUser.path
                let runtimeShare = "\(home)/.local/share/macsweep"
                let repoFallback = "\(home)/Documents/Code/macsweep"
                let pythonPath = FileManager.default.fileExists(atPath: "\(runtimeShare)/macsweep/cli.py")
                    ? runtimeShare
                    : repoFallback

                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
                proc.arguments = ["-m", "macsweep.cli"] + args

                var env = ProcessInfo.processInfo.environment
                env["PYTHONPATH"] = pythonPath
                env["HOME"] = home
                proc.environment = env

                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe

                do {
                    try proc.run()
                    registry.register(proc)
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    proc.waitUntilExit()
                    registry.unregister(proc)
                    let errStr = String(data: errData, encoding: .utf8) ?? ""
                    continuation.resume(returning: CLIResult(exitCode: proc.terminationStatus, stdout: outData, stderr: errStr))
                } catch {
                    continuation.resume(returning: CLIResult(exitCode: -1, stdout: Data(), stderr: error.localizedDescription))
                }
            }
        }
    }
}
