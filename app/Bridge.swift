import AppKit
import Foundation

struct CLIResult {
    let exitCode: Int32
    let stdout: Data
    let stderr: String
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

@MainActor
final class MacSweepStore: ObservableObject {
    @Published var scanResult: ScanPayload?
    @Published var history: HistoryPayload?
    @Published var status: StatusPayload?
    @Published var adviceByPath: [String: AdviceItem] = [:]
    @Published var lastAdvisorModel: String = ""

    @Published var isBusy: Bool = false
    @Published var busyLabel: String = ""
    @Published var isAdvising: Bool = false
    @Published var bannerMessage: String?
    @Published var bannerIsError: Bool = false

    private let decoder = JSONDecoder()
    private let processRegistry = ProcessRegistry()
    private var terminateObserver: NSObjectProtocol?

    init() {
        let registry = processRegistry
        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { _ in
            registry.terminateAll()
        }
    }

    deinit {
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

    func bootstrap() async {
        await refreshStatusAndHistory()
        await runScan()
    }

    func refreshStatusAndHistory() async {
        async let statusRes = runCLI(["status", "--json"])
        async let histRes = runCLI(["history", "--json"])
        let (s, h) = await (statusRes, histRes)

        if s.exitCode == 0, let decoded = try? decoder.decode(StatusPayload.self, from: s.stdout) {
            self.status = decoded
        }
        if h.exitCode == 0, let decoded = try? decoder.decode(HistoryPayload.self, from: h.stdout) {
            self.history = decoded
        }
    }

    func runScan() async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Scanning your Mac..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["scan", "--json"])
        if res.exitCode == 0, let decoded = try? decoder.decode(ScanPayload.self, from: res.stdout) {
            self.scanResult = decoded
            self.bannerIsError = false
            self.bannerMessage = "Scan complete: \(decoded.safeJunk.count) safe junk, \(decoded.organize.count) organize moves, \(decoded.review.count) for review."
        } else {
            showError("Scan failed: \(errorText(res))")
        }
        await refreshStatusAndHistory()
    }

    func cleanSafeJunk() async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Quarantining safe junk and organizing Downloads..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["clean", "--apply", "--json"])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Cleaned safe junk and organized Downloads. Everything is undoable in Undo & History."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Clean failed: \(errorText(res))")
        }
    }

    func actOnReview(item: FindingItem, action: String) async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Applying \(action) to \(item.fileName)..."
        defer { isBusy = false; busyLabel = "" }

        var args = [
            "act",
            "--path", item.path,
            "--action", action,
            "--rule", item.rule,
            "--fingerprint", item.fingerprint,
            "--json",
        ]
        if action == "move", let dest = item.suggestedDestination {
            args.append(contentsOf: ["--dest", dest])
        }
        if let label = item.launchdLabel, !label.isEmpty {
            args.append(contentsOf: ["--label", label])
        }

        let res = await runCLI(args)
        if res.exitCode == 0 {
            self.bannerIsError = false
            switch action {
            case "keep":
                self.bannerMessage = "Protected \(item.fileName) permanently."
            case "snooze":
                self.bannerMessage = "Snoozed \(item.fileName) for 30 days."
            case "move":
                self.bannerMessage = "Moved \(item.fileName) (undoable in Undo & History)."
            default:
                self.bannerMessage = "Quarantined \(item.fileName) (undoable in Undo & History)."
            }
            adviceByPath.removeValue(forKey: item.path)
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Action failed for \(item.fileName): \(errorText(res))")
        }
    }

    func askOllama() async {
        guard !isAdvising else { return }
        isAdvising = true
        defer { isAdvising = false }

        let res = await runCLI(["advise", "--json"])
        if let decoded = try? decoder.decode(AdvicePayload.self, from: res.stdout) {
            if let err = decoded.error {
                showError(err)
                return
            }
            self.adviceByPath = decoded.advice
            let modelName = decoded.model ?? decoded.models.first ?? "local model"
            self.lastAdvisorModel = modelName
            self.bannerIsError = false
            self.bannerMessage = "Local Ollama (\(modelName)) advised on \(decoded.advice.count) review item(s). Advisory only."
        } else {
            showError("Ollama advisor failed: \(errorText(res))")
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
        busyLabel = "Restoring run \(runId)..."
        defer { isBusy = false; busyLabel = "" }

        let res = await runCLI(["undo", "--run-id", runId, "--json"])
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Restored all eligible items from run \(runId)."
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
            self.bannerMessage = "Restored \(name) to \(shortenHomePath(src))."
            await refreshStatusAndHistory()
            await reloadScanQuietly()
        } else {
            showError("Restore failed for \(name): \(errorText(res))")
        }
    }

    func purgeQuarantine(all: Bool) async {
        guard !isBusy else { return }
        isBusy = true
        busyLabel = "Moving quarantine folders to macOS Trash..."
        defer { isBusy = false; busyLabel = "" }

        var args = ["purge", "--apply", "--json"]
        if all { args.append("--all") }
        let res = await runCLI(args)
        if res.exitCode == 0 {
            self.bannerIsError = false
            self.bannerMessage = "Moved quarantine folders to macOS Trash. Empty Finder Trash to reclaim disk space."
            await refreshStatusAndHistory()
        } else {
            showError("Purge failed: \(errorText(res))")
        }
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
            self.bannerMessage = enabled ? "Automatic upkeep enabled (app watch + hourly)." : "Automatic upkeep paused."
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
            showError("Could not add keep path: \(errorText(res))")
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
            showError("Could not remove keep path: \(errorText(res))")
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
