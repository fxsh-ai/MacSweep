import AppKit
import SwiftUI

struct MainWindowView: View {
    @ObservedObject var store: MacSweepStore
    @State private var selection: SidebarTab = MainWindowView.initialTab()

    private static func initialTab() -> SidebarTab {
        let args = CommandLine.arguments
        if let idx = args.firstIndex(of: "--tab"), idx + 1 < args.count {
            switch args[idx + 1].lowercased() {
            case "review": return .review
            case "undo": return .undo
            case "settings": return .settings
            default: return .scan
            }
        }
        return .scan
    }

    var body: some View {
        NavigationSplitView {
            List(SidebarTab.allCases, selection: $selection) { tab in
                HStack {
                    Label(tab.rawValue, systemImage: tab.symbol)
                    Spacer()
                    if tab == .review && store.reviewCount > 0 {
                        Text("\(store.reviewCount)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else if tab == .undo && store.restorableRunCount > 0 {
                        Text("\(store.restorableRunCount)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .tag(tab)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 185, ideal: 205)
        } detail: {
            VStack(spacing: 0) {
                if let message = store.bannerMessage {
                    StatusBanner(message: message, isError: store.bannerIsError) {
                        store.bannerMessage = nil
                    }
                }
                Group {
                    switch selection {
                    case .scan:
                        ScanCleanView(store: store, onOpenReview: { selection = .review }, onOpenUndo: { selection = .undo })
                    case .review:
                        ReviewView(store: store)
                    case .undo:
                        UndoHistoryView(store: store)
                    case .settings:
                        SettingsView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 860, minHeight: 580)
        .task {
            if store.scanResult == nil {
                await store.bootstrap()
            }
        }
    }
}

struct StatusBanner: View {
    let message: String
    let isError: Bool
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? Color.red : Color.accentColor)
            Text(message)
                .font(.callout)
                .lineLimit(2)
            Spacer()
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss message")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(isError ? Color.red.opacity(0.1) : Color.accentColor.opacity(0.08))
        Divider()
    }
}

struct MetricTile: View {
    let title: String
    let value: String
    let subtitle: String
    let symbol: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: symbol)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.title2.weight(.semibold).monospacedDigit())
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
        )
    }
}

struct ScanCleanView: View {
    @ObservedObject var store: MacSweepStore
    let onOpenReview: () -> Void
    let onOpenUndo: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Scan & Clean")
                        .font(.title2.weight(.semibold))
                    Text("Safe junk moves to reversible quarantine for 14 days before macOS Trash.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if store.isBusy {
                    ProgressView()
                        .controlSize(.small)
                    Text(store.busyLabel)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Button("Scan Now") {
                    Task { await store.runScan() }
                }
                .disabled(store.isBusy)

                Button("Clean Safe Junk") {
                    Task { await store.cleanSafeJunk() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isBusy || (store.safeJunkCount == 0 && store.organizeCount == 0))
            }

            HStack(spacing: 12) {
                MetricTile(
                    title: "Safe Junk",
                    value: "\(store.safeJunkCount)",
                    subtitle: formatBytes(store.safeJunkBytes),
                    symbol: "trash"
                )
                MetricTile(
                    title: "Organize Moves",
                    value: "\(store.organizeCount)",
                    subtitle: "Downloads older than 7d",
                    symbol: "folder"
                )
                MetricTile(
                    title: "Needs Review",
                    value: "\(store.reviewCount)",
                    subtitle: "Never auto-deleted",
                    symbol: "questionmark.folder"
                )
                .onTapGesture(perform: onOpenReview)
                MetricTile(
                    title: "Undoable Quarantine",
                    value: formatBytes(store.history?.quarantineBytes ?? 0),
                    subtitle: "\(store.restorableRunCount) restorable run(s)",
                    symbol: "arrow.uturn.backward.circle"
                )
                .onTapGesture(perform: onOpenUndo)
            }

            if let scan = store.scanResult {
                if scan.safeJunk.isEmpty && scan.organize.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "checkmark.shield")
                            .font(.system(size: 32))
                            .foregroundStyle(.secondary)
                        Text("Your Mac is tidy")
                            .font(.headline)
                        Text(
                            scan.review.isEmpty
                                ? "No safe junk, unsorted downloads, or review items found."
                                : "No safe junk or unsorted downloads found. \(scan.review.count) optional item(s) are waiting in Needs Review."
                        )
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        if !scan.review.isEmpty {
                            Button("Open Needs Review", action: onOpenReview)
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List {
                        if !scan.safeJunk.isEmpty {
                            Section("Safe Junk (Moves to Undoable Quarantine)") {
                                ForEach(scan.safeJunk) { item in
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(item.fileName).font(.body.weight(.medium))
                                            Text("\(shortenHomePath(item.path))  |  \(item.reason)")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                        }
                                        Spacer()
                                        Text(formatBytes(item.sizeBytes))
                                            .font(.callout.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                        Button {
                                            store.revealInFinder(item.path)
                                        } label: {
                                            Image(systemName: "folder")
                                        }
                                        .buttonStyle(.borderless)
                                        .accessibilityLabel("Reveal \(item.fileName) in Finder")
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }

                        if !scan.organize.isEmpty {
                            Section("Downloads Organization (Reversible Move)") {
                                ForEach(scan.organize) { item in
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(item.fileName).font(.body.weight(.medium))
                                            Text("Move to \(shortenHomePath(item.destination ?? ""))")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                        }
                                        Spacer()
                                        Text(formatBytes(item.sizeBytes))
                                            .font(.callout.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.vertical, 2)
                                }
                            }
                        }
                    }
                    .listStyle(.inset)
                }
            } else {
                VStack(spacing: 8) {
                    ProgressView("Scanning your Mac...")
                    Text("If macOS asks for folder access (Downloads, Desktop, Documents), click Allow so MacSweep can finish scanning.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 420)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(20)
    }
}

struct ReviewView: View {
    @ObservedObject var store: MacSweepStore

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Needs Review")
                        .font(.title2.weight(.semibold))
                    Text("Ambiguous items are never touched automatically. Choose what to quarantine, archive, keep, or snooze.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let autoModel = store.status?.ollamaModels.first {
                    Button {
                        Task { await store.askOllama() }
                    } label: {
                        if store.isAdvising {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text("Asking \(autoModel)...")
                            }
                        } else {
                            Label("Ask Local Ollama", systemImage: "cpu")
                        }
                    }
                    .disabled(store.isAdvising || store.isBusy || store.reviewCount == 0)
                    .help("Automatically uses \(autoModel) locally (advisory only)")
                } else {
                    Label("Ollama offline", systemImage: "cpu")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            let items = store.scanResult?.review ?? []
            if items.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "tray")
                        .font(.system(size: 30))
                        .foregroundStyle(.secondary)
                    Text("Nothing waiting for review")
                        .font(.headline)
                    Text("Run a scan anytime to check for new leftovers or loose files.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(items) { item in
                    ReviewRowView(
                        item: item,
                        advice: store.adviceByPath[item.path],
                        disabled: store.isBusy,
                        onAction: { action in
                            Task { await store.actOnReview(item: item, action: action) }
                        },
                        onReveal: { store.revealInFinder(item.path) }
                    )
                    .padding(.vertical, 4)
                }
                .listStyle(.inset)
            }
        }
        .padding(20)
    }
}

struct ReviewRowView: View {
    let item: FindingItem
    let advice: AdviceItem?
    let disabled: Bool
    let onAction: (String) -> Void
    let onReveal: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(item.fileName)
                    .font(.body.weight(.semibold))
                Spacer()
                Text(formatBytes(item.sizeBytes))
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text(shortenHomePath(item.path))
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Text(item.reason)
                .font(.callout)

            if let adv = advice {
                HStack(spacing: 6) {
                    Image(systemName: adviceSymbol(adv.verdict))
                    Text("Ollama (\(adv.verdict), \(adv.confidence) confidence): \(adv.summary)")
                        .font(.caption)
                }
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color(nsColor: .controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }

            HStack(spacing: 8) {
                if item.suggestedAction == "move", let dest = item.suggestedDestination {
                    Button("Move to Archive") { onAction("move") }
                        .buttonStyle(.borderedProminent)
                        .disabled(disabled)
                        .help("Move to \(shortenHomePath(dest))")
                }
                if item.suggestedAction == "unload_and_trash" {
                    Button("Unload & Quarantine") { onAction("unload_and_trash") }
                        .buttonStyle(.borderedProminent)
                        .disabled(disabled)
                } else if item.suggestedAction != "review_only" {
                    Button("Quarantine") { onAction("trash") }
                        .buttonStyle(.bordered)
                        .disabled(disabled)
                }
                Button("Keep Forever") { onAction("keep") }
                    .buttonStyle(.bordered)
                    .disabled(disabled)
                Button("Snooze 30d") { onAction("snooze") }
                    .buttonStyle(.bordered)
                    .disabled(disabled)
                Spacer()
                Button(action: onReveal) {
                    Label("Reveal", systemImage: "folder")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
            }
        }
    }

    private func adviceSymbol(_ verdict: String) -> String {
        switch verdict {
        case "trash": return "trash"
        case "archive": return "archivebox"
        default: return "shield"
        }
    }
}

struct UndoHistoryView: View {
    @ObservedObject var store: MacSweepStore
    @State private var expandedRuns: Set<String> = []
    @State private var confirmPurgeAll: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Undo & History")
                        .font(.title2.weight(.semibold))
                    Text("Restore an entire run or any individual file with one click. Quarantined items stay here for 14 days.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Move All Quarantine to Trash") {
                    confirmPurgeAll = true
                }
                .disabled(store.isBusy || (store.history?.quarantineBytes ?? 0) == 0)
            }
            .confirmationDialog(
                "Move all quarantined runs to macOS Trash?",
                isPresented: $confirmPurgeAll
            ) {
                Button("Move to macOS Trash", role: .destructive) {
                    Task { await store.purgeQuarantine(all: true) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Files will move from macsweep quarantine to Finder Trash. Empty Finder Trash when ready to reclaim \(formatBytes(store.history?.quarantineBytes ?? 0)).")
            }

            let runs = store.history?.runs ?? []
            if runs.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "clock.arrow.circlepath")
                        .font(.system(size: 30))
                        .foregroundStyle(.secondary)
                    Text("No history yet")
                        .font(.headline)
                    Text("Every cleanup and organization move will appear here with one-click Undo.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List {
                    ForEach(runs) { run in
                        DisclosureGroup(
                            isExpanded: Binding(
                                get: { expandedRuns.contains(run.runId) },
                                set: { isOpen in
                                    if isOpen { expandedRuns.insert(run.runId) } else { expandedRuns.remove(run.runId) }
                                }
                            )
                        ) {
                            ForEach(run.items) { item in
                                HStack(spacing: 10) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.fileName).font(.callout.weight(.medium))
                                        Text(shortenHomePath(item.src))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                    Spacer()
                                    Text(formatBytes(item.sizeBytes))
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    if item.restorable {
                                        Button("Restore") {
                                            Task { await store.undoItem(runId: run.runId, src: item.src) }
                                        }
                                        .controlSize(.small)
                                        .disabled(store.isBusy)
                                    } else {
                                        Text(itemStateLabel(item.state))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(run.formattedDate)  (\(run.itemCount) item\(run.itemCount == 1 ? "" : "s"))")
                                        .font(.body.weight(.medium))
                                    Text("Run \(run.runId)  |  \(formatBytes(run.totalBytes))  |  \(run.restorableCount) restorable")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if run.restorableCount > 0 {
                                    Button("Undo Entire Run") {
                                        Task { await store.undoRun(runId: run.runId) }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .controlSize(.small)
                                    .disabled(store.isBusy)
                                } else {
                                    Text("Nothing left to restore")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
                .listStyle(.inset)
            }
        }
        .padding(20)
    }

    private func itemStateLabel(_ state: String) -> String {
        switch state {
        case "restored": return "Restored"
        case "path_occupied": return "Original exists"
        default: return "In Trash / Gone"
        }
    }
}

struct SettingsView: View {
    @ObservedObject var store: MacSweepStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Auto Upkeep & Rules")
                    .font(.title2.weight(.semibold))

                GroupBox("Automatic Background Upkeep") {
                    VStack(alignment: .leading, spacing: 10) {
                        Toggle(
                            "Watch Applications folders and run hourly/weekly upkeep",
                            isOn: Binding(
                                get: { store.status?.launchAgentInstalled ?? false },
                                set: { enabled in Task { await store.setScheduleEnabled(enabled) } }
                            )
                        )
                        .disabled(store.isBusy)

                        Text("Tracks \(store.status?.trackedApps ?? 0) installed apps. Waits 10 minutes after an app disappears before flagging leftovers. Notifications are limited to one weekly digest.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
                }

                GroupBox("Protected Keep-Forever Paths") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Files and folders listed here are never moved, organized, or flagged.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Add File or Folder...") {
                                pickKeepPath()
                            }
                        }
                        let keeps = store.status?.keepPaths ?? []
                        if keeps.isEmpty {
                            Text("No custom keep paths added yet. Built-in protections still guard git repos, credentials, media libraries, and AI tool folders.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(keeps, id: \.self) { path in
                                HStack {
                                    Text(shortenHomePath(path))
                                        .font(.callout)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer()
                                    Button("Remove") {
                                        Task { await store.removeKeepPath(path) }
                                    }
                                    .controlSize(.small)
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
                }

                GroupBox("Local Ollama Advisor") {
                    VStack(alignment: .leading, spacing: 6) {
                        let models = store.status?.ollamaModels ?? []
                        if let autoModel = models.first {
                            Text("Auto-selected local model: \(autoModel)")
                                .font(.callout)
                            Text("MacSweep picks the fastest installed Ollama model automatically. It only reads file metadata (name, path, size, rule) and gives advice inside Needs Review. It never deletes files.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Ollama is not running on http://127.0.0.1:11434. Start Ollama to enable local review advice.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
                }

                GroupBox("Recent Background Log") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("~/.local/state/macsweep/launchd.log")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Refresh") {
                                Task { await store.refreshStatusAndHistory() }
                            }
                            .controlSize(.small)
                        }
                        let lines = store.status?.logTail ?? []
                        Text(lines.isEmpty ? "No background runs logged yet." : lines.joined(separator: "\n"))
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(6)
                }
            }
            .padding(20)
        }
    }

    private func pickKeepPath() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Protect Forever"
        if panel.runModal() == .OK, let url = panel.url {
            Task { await store.addKeepPath(url.path) }
        }
    }
}
