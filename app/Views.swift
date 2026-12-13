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
            case "ai", "ask": return .askAI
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
                HStack(spacing: 8) {
                    Label(tab.rawValue, systemImage: tab.symbol)
                    Spacer()
                    if tab == .review && store.reviewCount > 0 {
                        SidebarCountBadge(count: store.reviewCount)
                    } else if tab == .undo && store.restorableRunCount > 0 {
                        SidebarCountBadge(count: store.restorableRunCount)
                    }
                }
                .padding(.vertical, 2)
                .tag(tab)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 190, ideal: 210)
        } detail: {
            VStack(spacing: 0) {
                if let message = store.bannerMessage {
                    StatusBanner(
                        message: message,
                        isError: store.bannerIsError,
                        undoRunId: store.bannerUndoRunId,
                        onUndo: { rid in Task { await store.undoRun(runId: rid) } },
                        onDismiss: {
                            store.bannerMessage = nil
                            store.bannerUndoRunId = nil
                        }
                    )
                }
                Group {
                    switch selection {
                    case .scan:
                        ScanCleanView(
                            store: store,
                            onOpenReview: { selection = .review },
                            onOpenUndo: { selection = .undo }
                        )
                    case .review:
                        ReviewView(store: store)
                    case .askAI:
                        AskAIView(store: store)
                    case .undo:
                        UndoHistoryView(store: store)
                    case .settings:
                        SettingsView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 920, minHeight: 620)
        .task {
            if store.scanResult == nil {
                await store.bootstrap()
            }
        }
    }
}

struct SidebarCountBadge: View {
    let count: Int

    var body: some View {
        Text("\(count)")
            .font(.caption2.weight(.semibold).monospacedDigit())
            .foregroundStyle(.secondary)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Color(nsColor: .separatorColor).opacity(0.35))
            .clipShape(Capsule())
    }
}

struct FileIconView: View {
    let path: String
    var size: CGFloat = 38

    var body: some View {
        Image(nsImage: NSWorkspace.shared.icon(forFile: path))
            .resizable()
            .interpolation(.high)
            .scaledToFit()
            .frame(width: size, height: size)
    }
}

struct StatusBanner: View {
    let message: String
    let isError: Bool
    var undoRunId: String? = nil
    var onUndo: ((String) -> Void)? = nil
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? Color.red : Color.accentColor)
            Text(message)
                .font(.callout)
                .lineLimit(2)
            Spacer()
            if let runId = undoRunId, let onUndo = onUndo {
                Button("Undo") {
                    onUndo(runId)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Dismiss message")
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .background(isError ? Color.red.opacity(0.1) : Color.accentColor.opacity(0.08))
        Divider()
    }
}

struct SurfaceCard<Content: View>: View {
    var padding: CGFloat = 16
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Color(nsColor: .separatorColor).opacity(0.65), lineWidth: 1)
            )
    }
}

struct DiskStorageBar: View {
    let totalBytes: Int64
    let usedBytes: Int64
    let freeBytes: Int64
    let recentlyCleanedBytes: Int64

    var body: some View {
        let ratio = totalBytes > 0 ? min(1.0, max(0.0, Double(usedBytes) / Double(totalBytes))) : 0.0
        SurfaceCard(padding: 14) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("Macintosh HD", systemImage: "internaldrive")
                        .font(.callout.weight(.semibold))
                    Spacer()
                    Text("\(formatBytes(freeBytes)) available of \(formatBytes(totalBytes))")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule()
                            .fill(Color(nsColor: .separatorColor).opacity(0.35))
                        Capsule()
                            .fill(ratio > 0.85 ? Color.orange : Color.accentColor)
                            .frame(width: max(8, geo.size.width * ratio))
                    }
                }
                .frame(height: 8)
                HStack(spacing: 14) {
                    Text("Used: \(formatBytes(usedBytes))")
                    if recentlyCleanedBytes > 0 {
                        Text("Recoverable in Undo: \(formatBytes(recentlyCleanedBytes))")
                    }
                    Spacer()
                }
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            }
        }
    }
}

struct MetricTile: View {
    let title: String
    let value: String
    let subtitle: String
    let symbol: String
    var action: (() -> Void)? = nil

    var body: some View {
        Group {
            if let action = action {
                Button(action: action) { tileBody }
                    .buttonStyle(.plain)
            } else {
                tileBody
            }
        }
    }

    private var tileBody: some View {
        SurfaceCard(padding: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.title2.weight(.semibold).monospacedDigit())
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
    }
}

struct ScanCleanView: View {
    @ObservedObject var store: MacSweepStore
    let onOpenReview: () -> Void
    let onOpenUndo: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Smart Scan")
                            .font(.title.weight(.semibold))
                        Text("Finds junk, deleted-app leftovers, unused apps, duplicates, and large neglected files.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if store.isBusy {
                        ProgressView().controlSize(.small)
                        Text(store.busyLabel)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Button("Scan Now") {
                        Task { await store.runScan() }
                    }
                    .controlSize(.large)
                    .disabled(store.isBusy)

                    Button("Clean Now") {
                        Task { await store.cleanSafeJunk() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(store.isBusy || (store.safeJunkCount == 0 && store.organizeCount == 0))
                }

                if let s = store.status, let total = s.diskTotalBytes, total > 0 {
                    DiskStorageBar(
                        totalBytes: total,
                        usedBytes: s.diskUsedBytes ?? 0,
                        freeBytes: s.diskFreeBytes ?? 0,
                        recentlyCleanedBytes: store.history?.quarantineBytes ?? s.quarantineBytes
                    )
                }

                HStack(spacing: 12) {
                    MetricTile(
                        title: "Ready to Clean",
                        value: "\(store.safeJunkCount)",
                        subtitle: store.safeJunkCount == 0 ? "All clear" : formatBytes(store.safeJunkBytes),
                        symbol: "trash"
                    )
                    MetricTile(
                        title: "Downloads to Sort",
                        value: "\(store.organizeCount)",
                        subtitle: "Older than 7 days",
                        symbol: "folder"
                    )
                    MetricTile(
                        title: "Questions for You",
                        value: "\(store.reviewCount)",
                        subtitle: store.reviewCount == 0 ? "Nothing pending" : "Unused apps & large files",
                        symbol: "questionmark.folder",
                        action: onOpenReview
                    )
                    MetricTile(
                        title: "Recently Cleaned",
                        value: formatBytes(store.history?.quarantineBytes ?? 0),
                        subtitle: "\(store.restorableRunCount) undoable run(s)",
                        symbol: "arrow.uturn.backward.circle",
                        action: onOpenUndo
                    )
                }

                if let scan = store.scanResult {
                    if scan.safeJunk.isEmpty && scan.organize.isEmpty {
                        SurfaceCard(padding: 28) {
                            VStack(spacing: 10) {
                                Image(systemName: "checkmark.shield")
                                    .font(.system(size: 34))
                                    .foregroundStyle(Color.accentColor)
                                Text("Your Mac is clean")
                                    .font(.headline)
                                Text(
                                    scan.review.isEmpty
                                        ? "No automatic junk or unsorted downloads were found."
                                        : "No automatic junk left. You have \(scan.review.count) optional suggestion(s) in Review."
                                )
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                if !scan.review.isEmpty {
                                    Button("Review Suggestions", action: onOpenReview)
                                        .buttonStyle(.borderedProminent)
                                        .padding(.top, 4)
                                }
                            }
                            .frame(maxWidth: .infinity)
                        }
                    } else {
                        if !scan.safeJunk.isEmpty {
                            VStack(alignment: .leading, spacing: 10) {
                                Text("Safe to Clean Automatically")
                                    .font(.headline)
                                ForEach(scan.safeJunk) { item in
                                    SurfaceCard(padding: 12) {
                                        HStack(spacing: 12) {
                                            FileIconView(path: item.path, size: 32)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(item.title)
                                                    .font(.body.weight(.medium))
                                                Text(item.reason)
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                            Spacer()
                                            Text(formatBytes(item.sizeBytes))
                                                .font(.callout.weight(.medium).monospacedDigit())
                                                .foregroundStyle(.secondary)
                                            Button {
                                                store.revealInFinder(item.path)
                                            } label: {
                                                Image(systemName: "folder")
                                            }
                                            .buttonStyle(.borderless)
                                            .accessibilityLabel("Reveal \(item.title) in Finder")
                                        }
                                    }
                                }
                            }
                        }

                        if !scan.organize.isEmpty {
                            VStack(alignment: .leading, spacing: 10) {
                                Text("Downloads to Organize")
                                    .font(.headline)
                                ForEach(scan.organize) { item in
                                    SurfaceCard(padding: 12) {
                                        HStack(spacing: 12) {
                                            FileIconView(path: item.path, size: 32)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(item.fileName)
                                                    .font(.body.weight(.medium))
                                                Text("Move to \(shortenHomePath(item.destination ?? ""))")
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                            Spacer()
                                            Text(formatBytes(item.sizeBytes))
                                                .font(.callout.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    SurfaceCard(padding: 32) {
                        VStack(spacing: 10) {
                            ProgressView()
                            Text("Running Smart Scan...")
                                .font(.headline)
                            Text("If macOS asks for folder access (Downloads, Desktop, Documents), click Allow so MacSweep can finish scanning.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .frame(maxWidth: 420)
                        }
                        .frame(maxWidth: .infinity)
                    }
                }
            }
            .padding(24)
        }
    }
}

struct ReviewView: View {
    @ObservedObject var store: MacSweepStore
    @State private var category: ReviewCategory = .all
    @State private var selectedAppIds: Set<String> = []

    private var allItems: [FindingItem] { store.scanResult?.review ?? [] }
    private var snoozedItems: [SnoozedItem] { store.status?.snoozedItems ?? [] }

    private var visibleCategories: [ReviewCategory] {
        ReviewCategory.allCases.filter { cat in
            cat == .all || cat == category || countFor(cat) > 0
        }
    }

    private var filteredItems: [FindingItem] {
        if category == .snoozed { return [] }
        if category == .all { return allItems }
        return allItems.filter { $0.reviewCategory == category }
    }

    private func countFor(_ cat: ReviewCategory) -> Int {
        if cat == .all { return allItems.count }
        if cat == .snoozed { return snoozedItems.count }
        return allItems.filter { $0.reviewCategory == cat }.count
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Review")
                            .font(.title.weight(.semibold))
                        Text("MacSweep handles obvious junk on its own. It only asks here when it needs your call.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if let autoModel = store.status?.ollamaModels.first {
                        Button {
                            Task { await store.askOllama(forceRefresh: true, quiet: false) }
                        } label: {
                            if store.isAdvising {
                                HStack(spacing: 6) {
                                    ProgressView().controlSize(.small)
                                    Text("Updating notes...")
                                }
                            } else {
                                Label("Refresh AI Notes", systemImage: "cpu")
                            }
                        }
                        .controlSize(.regular)
                        .disabled(store.isAdvising || store.isBusy || store.reviewCount == 0)
                        .help("Uses local Ollama (\(autoModel)) automatically")
                    }
                }

                HStack(spacing: 8) {
                    ForEach(visibleCategories) { cat in
                        CategoryFilterPill(
                            title: cat.rawValue,
                            count: countFor(cat),
                            isSelected: category == cat
                        ) {
                            category = cat
                        }
                    }
                    Spacer()
                    if !selectedAppIds.isEmpty {
                        let chosen = allItems.filter { selectedAppIds.contains($0.id) }
                        Button("Clear") { selectedAppIds.removeAll() }
                            .buttonStyle(.borderless)
                            .foregroundStyle(.secondary)
                        Button("Uninstall Selected (\(chosen.count))") {
                            selectedAppIds.removeAll()
                            Task { await store.uninstallSelectedApps(items: chosen) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)
                        .help("Prompts Touch ID once for all selected apps")
                    } else if !filteredItems.isEmpty {
                        let total = filteredItems.reduce(Int64(0)) { $0 + $1.sizeBytes }
                        Text("\(formatBytes(total)) total")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                if !allItems.filter({ $0.rule == "unused_app" }).isEmpty && category != .snoozed {
                    let unusedApps = filteredItems.filter { $0.rule == "unused_app" }
                    if !unusedApps.isEmpty {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.circle")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("Tip: select multiple unused apps using the circles to uninstall them all with one Touch ID prompt.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            let allSelected = unusedApps.allSatisfy { selectedAppIds.contains($0.id) }
                            Button(allSelected ? "Deselect All" : "Select All Apps") {
                                if allSelected {
                                    for a in unusedApps { selectedAppIds.remove(a.id) }
                                } else {
                                    for a in unusedApps { selectedAppIds.insert(a.id) }
                                }
                            }
                            .buttonStyle(.borderless)
                            .font(.caption)
                        }
                    }
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 14)

            Divider()

            if category == .snoozed {
                if snoozedItems.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "clock")
                            .font(.system(size: 32))
                            .foregroundStyle(.secondary)
                        Text("No snoozed items")
                            .font(.headline)
                        Text("Items you click Snooze 30d on will appear here so you can bring them back anytime.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 12) {
                            ForEach(snoozedItems) { snoozed in
                                SurfaceCard(padding: 14) {
                                    HStack(spacing: 12) {
                                        if !snoozed.path.isEmpty {
                                            FileIconView(path: snoozed.path, size: 34)
                                        }
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text(snoozed.title)
                                                .font(.headline)
                                            Text("Returns to Review in \(snoozed.daysRemaining) day\(snoozed.daysRemaining == 1 ? "" : "s")")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Button("Bring Back Now") {
                                            Task { await store.unsnoozeItem(snoozed) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                        }
                        .padding(24)
                    }
                }
            } else if filteredItems.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "checkmark.circle")
                        .font(.system(size: 34))
                        .foregroundStyle(.secondary)
                    Text(category == .all ? "No decisions needed" : "Nothing in \(category.rawValue)")
                        .font(.headline)
                    Text("Everything clear here. MacSweep will alert you only if something new needs your call.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 12) {
                        ForEach(filteredItems) { item in
                            ReviewCardView(
                                item: item,
                                advice: store.adviceByPath[item.path],
                                disabled: false,
                                isSelected: selectedAppIds.contains(item.id),
                                onToggleSelect: item.rule == "unused_app" ? {
                                    if selectedAppIds.contains(item.id) {
                                        selectedAppIds.remove(item.id)
                                    } else {
                                        selectedAppIds.insert(item.id)
                                    }
                                } : nil,
                                onAction: { action, days in
                                    selectedAppIds.remove(item.id)
                                    Task { await store.actOnReview(item: item, action: action, snoozeDays: days) }
                                },
                                onOpen: { store.openOrPreview(item.path) },
                                onReveal: { store.revealInFinder(item.path) }
                            )
                            .transition(.asymmetric(insertion: .opacity, removal: .opacity.combined(with: .move(edge: .top))))
                        }
                    }
                    .animation(.easeOut(duration: 0.22), value: filteredItems.map(\.id))
                    .padding(24)
                }
            }
        }
    }
}

struct CategoryFilterPill: View {
    let title: String
    let count: Int
    let isSelected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text(title)
                    .font(.callout.weight(isSelected ? .semibold : .regular))
                Text("\(count)")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .opacity(0.75)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 5)
            .background(isSelected ? Color.accentColor : Color(nsColor: .controlBackgroundColor))
            .foregroundStyle(isSelected ? Color.white : Color.primary)
            .clipShape(Capsule())
            .overlay(
                Capsule()
                    .stroke(isSelected ? Color.clear : Color(nsColor: .separatorColor).opacity(0.7), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }
}

struct ReviewCardView: View {
    let item: FindingItem
    let advice: AdviceItem?
    let disabled: Bool
    var isSelected: Bool = false
    var onToggleSelect: (() -> Void)? = nil
    let onAction: (String, Int?) -> Void
    let onOpen: () -> Void
    let onReveal: () -> Void

    private var isUnusedApp: Bool { item.rule == "unused_app" }

    var body: some View {
        SurfaceCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 14) {
                    if let toggle = onToggleSelect {
                        Button(action: toggle) {
                            Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                .font(.title3)
                                .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                        }
                        .buttonStyle(.plain)
                        .padding(.top, 9)
                        .accessibilityLabel(isSelected ? "Deselect \(item.title)" : "Select \(item.title) for batch uninstall")
                    }
                    Button(action: onOpen) {
                        FileIconView(path: item.path, size: 42)
                    }
                    .buttonStyle(.plain)
                    .help(isUnusedApp ? "Reveal in Finder" : "Open file to view")

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .center, spacing: 8) {
                            Button(action: onOpen) {
                                Text(item.title)
                                    .font(.headline)
                                    .lineLimit(1)
                            }
                            .buttonStyle(.plain)
                            .help(isUnusedApp ? "Reveal in Finder" : "Click to open and view file")
                            if isUnusedApp {
                                TagBadge(label: "Unused App", symbol: "app.badge", tint: .accentColor)
                            } else {
                                RiskBadge(level: item.riskLevel ?? "medium")
                            }
                            Spacer()
                            Text(formatBytes(item.sizeBytes))
                                .font(.callout.weight(.semibold).monospacedDigit())
                        }

                        Text(headlineText)
                            .font(.callout)
                            .foregroundStyle(.primary)

                        if let detail = secondaryDetailText {
                            Text(detail)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                if let adv = advice, !isUnusedApp {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "cpu")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.top, 1)
                        Text("Local AI: \(adv.summary)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .windowBackgroundColor).opacity(0.6))
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                }

                Divider()

                HStack(spacing: 10) {
                    Button(action: onReveal) {
                        HStack(spacing: 4) {
                            Image(systemName: "folder")
                            Text(shortenHomePath(item.path))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("Show in Finder")

                    Spacer()

                    Button("Snooze 30d") { onAction("snooze", 30) }
                        .buttonStyle(.borderless)
                        .foregroundStyle(.secondary)
                        .disabled(disabled)

                    if isUnusedApp {
                        Button("Still Using") { onAction("snooze", 90) }
                            .buttonStyle(.bordered)
                            .disabled(disabled)
                            .help("Hides for 90 days, then checks in again if still unused")
                        Button("Uninstall App") { onAction("trash", nil) }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .disabled(disabled)
                    } else {
                        Button("Keep") { onAction("keep", nil) }
                            .buttonStyle(.bordered)
                            .disabled(disabled)
                        if item.suggestedAction == "move", let dest = item.suggestedDestination {
                            Button("Move to Archive") { onAction("move", nil) }
                                .buttonStyle(.borderedProminent)
                                .disabled(disabled)
                                .help("Move to \(shortenHomePath(dest))")
                        } else if item.suggestedAction == "unload_and_trash" {
                            Button("Disable & Remove") { onAction("unload_and_trash", nil) }
                                .buttonStyle(.borderedProminent)
                                .disabled(disabled)
                        } else if item.suggestedAction != "review_only" {
                            Button("Remove") { onAction("trash", nil) }
                                .buttonStyle(.borderedProminent)
                                .disabled(disabled)
                        }
                    }
                }
            }
        }
    }

    private var headlineText: String {
        if isUnusedApp {
            let base = item.reason.components(separatedBy: " (").first ?? item.reason
            return "\(base). Still using it?"
        }
        if let builtIn = item.whatItIs, !builtIn.isEmpty, item.rule != "loose_home_folder" {
            return builtIn
        }
        if let ai = advice?.whatItIs, !ai.isEmpty { return ai }
        return item.reason
    }

    private var secondaryDetailText: String? {
        if isUnusedApp {
            return "Moves the app to Finder Trash and removes its hidden Library files. You can always re-download it later."
        }
        if let builtIn = item.ifDeleted, !builtIn.isEmpty, item.rule != "loose_home_folder" {
            return "If removed: \(builtIn)"
        }
        if let ai = advice?.riskIfDeleted, !ai.isEmpty {
            return "If removed: \(ai)"
        }
        return nil
    }
}

struct TagBadge: View {
    let label: String
    let symbol: String
    let tint: Color

    var body: some View {
        Label(label, systemImage: symbol)
            .font(.caption2.weight(.medium))
            .foregroundStyle(tint)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tint.opacity(0.12))
            .clipShape(Capsule())
    }
}

struct RiskBadge: View {
    let level: String

    var body: some View {
        let (label, symbol, tint): (String, String, Color) = {
            switch level.lowercased() {
            case "low": return ("Safe to Remove", "checkmark.shield", .green)
            case "high": return ("Personal File", "exclamationmark.shield", .orange)
            default: return ("Check First", "info.circle", .secondary)
            }
        }()
        TagBadge(label: label, symbol: symbol, tint: tint)
    }
}

struct AskAIView: View {
    @ObservedObject var store: MacSweepStore
    @State private var draft: String = ""

    private let examples: [String] = [
        "Uninstall the Mos app and clean its leftover files",
        "What big files are in my Downloads right now?",
        "Create a Documents/Receipts folder and move any receipt PDFs there",
    ]

    var body: some View {
        HStack(spacing: 0) {
            // Left: saved conversations list
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text("Chats")
                        .font(.headline)
                    Spacer()
                    Button {
                        store.startNewChat()
                    } label: {
                        Image(systemName: "square.and.pencil")
                    }
                    .buttonStyle(.borderless)
                    .help("New Conversation")
                    .accessibilityLabel("New Conversation")
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)

                Divider()

                if store.chats.isEmpty {
                    VStack(spacing: 6) {
                        Text("No past chats yet")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 4) {
                            ForEach(store.chats) { chat in
                                let selected = store.activeChatId == chat.id
                                HStack(spacing: 6) {
                                    Button {
                                        store.activeChatId = chat.id
                                    } label: {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(chat.title)
                                                .font(.callout.weight(selected ? .semibold : .regular))
                                                .lineLimit(1)
                                            Text("\(chat.messages.count) message\(chat.messages.count == 1 ? "" : "s")")
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                        }
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                    }
                                    .buttonStyle(.plain)

                                    Button {
                                        Task { await store.deleteChat(id: chat.id) }
                                    } label: {
                                        Image(systemName: "trash")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("Delete chat \(chat.title)")
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(selected ? Color.accentColor.opacity(0.15) : Color.clear)
                                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                            }
                        }
                        .padding(8)
                    }
                }
            }
            .frame(width: 215)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.45))

            Divider()

            // Right: active conversation thread + composer
            VStack(spacing: 0) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(store.activeChat?.title ?? "New Conversation")
                            .font(.headline)
                            .lineLimit(1)
                        let models = store.status?.ollamaModels ?? []
                        Text(
                            models.isEmpty
                                ? "Ollama offline (open Ollama.app to chat)"
                                : "Local Ollama (\(models.last ?? models.first ?? "local"))  |  All file changes are undoable"
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 12)

                Divider()

                let messages = store.activeChat?.messages ?? []
                let ollamaOffline = (store.status?.ollamaModels ?? []).isEmpty
                if messages.isEmpty && store.pendingUserMessage == nil && ollamaOffline {
                    OllamaSetupView(onRecheck: {
                        await store.refreshStatusAndHistory()
                    })
                } else if messages.isEmpty && store.pendingUserMessage == nil {
                    VStack(spacing: 16) {
                        Image(systemName: "cpu")
                            .font(.system(size: 32))
                            .foregroundStyle(.secondary)
                        Text("Ask MacSweep anything about your files")
                            .font(.headline)
                        Text("Have a normal conversation, ask what is taking up space, or tell it to reorganize specific files. Every file change is clickable and undoable.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 420)

                        VStack(spacing: 8) {
                            ForEach(examples, id: \.self) { ex in
                                Button {
                                    draft = ex
                                } label: {
                                    HStack {
                                        Image(systemName: "arrow.turn.down.right")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                        Text(ex).font(.callout)
                                        Spacer()
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 8)
                                    .background(Color(nsColor: .controlBackgroundColor))
                                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                                            .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .frame(maxWidth: 460)
                    }
                    .padding(24)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 14) {
                                ForEach(messages) { msg in
                                    ChatBubbleView(
                                        message: msg,
                                        onOpenFile: { path in store.openOrPreview(path) },
                                        onRevealFile: { path in store.revealInFinder(path) },
                                        onUndoRun: { runId in Task { await store.undoRun(runId: runId) } }
                                    )
                                    .id(msg.id)
                                }
                                if let pending = store.pendingUserMessage {
                                    HStack {
                                        Spacer(minLength: 60)
                                        Text(pending)
                                            .font(.callout)
                                            .padding(.horizontal, 14)
                                            .padding(.vertical, 10)
                                            .background(Color.accentColor)
                                            .foregroundStyle(Color.white)
                                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                                    }
                                    HStack(spacing: 8) {
                                        ProgressView().controlSize(.small)
                                        Text("Inspecting your Mac & thinking...")
                                            .font(.callout)
                                            .foregroundStyle(.secondary)
                                    }
                                    .id("thinking")
                                }
                            }
                            .padding(20)
                        }
                        .onChange(of: messages.count) { _, _ in
                            if let lastId = messages.last?.id {
                                withAnimation { proxy.scrollTo(lastId, anchor: .bottom) }
                            }
                        }
                        .onChange(of: store.pendingUserMessage) { _, newVal in
                            if newVal != nil {
                                withAnimation { proxy.scrollTo("thinking", anchor: .bottom) }
                            }
                        }
                    }
                }

                Divider()

                HStack(spacing: 10) {
                    TextField("Message MacSweep AI...", text: $draft)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { send() }
                        .disabled(store.isChatting || (store.status?.ollamaModels.isEmpty ?? true))

                    Button("Send") { send() }
                        .buttonStyle(.borderedProminent)
                        .disabled(
                            store.isChatting
                                || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                || (store.status?.ollamaModels.isEmpty ?? true)
                        )
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
        }
    }

    private func send() {
        let trimmed = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        draft = ""
        Task { await store.sendChatMessage(trimmed) }
    }
}

private struct OllamaSetupView: View {
    let onRecheck: () async -> Void
    @State private var copiedModel: String? = nil
    @State private var isChecking = false

    private let recommendedModels: [(name: String, size: String, note: String)] = [
        ("gemma3:4b", "~3.3 GB", "Best default (8 GB+ RAM). Fast for Needs Review notes and everyday chat."),
        ("qwen2.5:7b", "~4.7 GB", "Best for AI Chat commands (16 GB+ RAM). Stronger instruction following."),
        ("llama3.2:3b", "~2.0 GB", "Lightest option for smaller Macs or quick summaries."),
    ]

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "cpu")
                .font(.system(size: 32))
                .foregroundStyle(.secondary)
            Text("Local AI is optional (Ollama not detected)")
                .font(.headline)
            Text("Scan, Smart Clean, Needs Review, Undo, and Auto Upkeep all work without Ollama. Install Ollama and pull a local model to unlock AI Chat and AI review notes.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)

            VStack(alignment: .leading, spacing: 8) {
                Text("Recommended models")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                ForEach(recommendedModels, id: \.name) { item in
                    HStack(alignment: .top, spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(item.name)
                                    .font(.callout.monospaced().weight(.semibold))
                                Text(item.size)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Text(item.note)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(copiedModel == item.name ? "Copied" : "Copy pull") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString("ollama pull \(item.name)", forType: .string)
                            copiedModel = item.name
                        }
                        .controlSize(.small)
                    }
                    .padding(10)
                    .background(Color(nsColor: .controlBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(Color(nsColor: .separatorColor).opacity(0.6), lineWidth: 1)
                    )
                }
            }
            .frame(maxWidth: 480)

            HStack(spacing: 10) {
                Button("Download Ollama") {
                    if let url = URL(string: "https://ollama.com/download") {
                        NSWorkspace.shared.open(url)
                    }
                }
                .buttonStyle(.borderedProminent)

                Button {
                    guard !isChecking else { return }
                    isChecking = true
                    Task {
                        await onRecheck()
                        isChecking = false
                    }
                } label: {
                    if isChecking {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Checking...")
                        }
                    } else {
                        Text("Recheck Ollama")
                    }
                }
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct ChatBubbleView: View {
    let message: ChatMessageItem
    let onOpenFile: (String) -> Void
    let onRevealFile: (String) -> Void
    let onUndoRun: (String) -> Void
    @State private var showSteps: Bool = false

    var body: some View {
        if message.role == "user" {
            HStack {
                Spacer(minLength: 60)
                Text(message.content)
                    .font(.callout)
                    .textSelection(.enabled)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color.accentColor)
                    .foregroundStyle(Color.white)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
        } else {
            HStack {
                VStack(alignment: .leading, spacing: 10) {
                    if let steps = message.agentSteps, !steps.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Button {
                                withAnimation(.easeInOut(duration: 0.15)) {
                                    showSteps.toggle()
                                }
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: showSteps ? "chevron.down" : "chevron.right")
                                        .font(.caption2)
                                    Image(systemName: "magnifyingglass")
                                        .font(.caption2)
                                    Text("Checked \(steps.count) location\(steps.count == 1 ? "" : "s")")
                                        .font(.caption.weight(.medium))
                                }
                                .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)

                            if showSteps {
                                VStack(alignment: .leading, spacing: 3) {
                                    ForEach(steps) { step in
                                        HStack(spacing: 6) {
                                            Text("• \(step.summary)")
                                                .font(.caption2.weight(.medium))
                                            Text(step.detail)
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                        }
                                    }
                                }
                                .padding(.leading, 14)
                                .padding(.top, 2)
                            }
                        }
                    }

                    Text(message.content)
                        .font(.callout)
                        .textSelection(.enabled)

                    if !message.modifiedFiles.isEmpty {
                        FinderChangesView(
                            files: message.modifiedFiles,
                            runId: message.runId,
                            onOpenFile: onOpenFile,
                            onRevealFile: onRevealFile,
                            onUndoRun: onUndoRun
                        )
                    }

                    if !message.skipped.isEmpty {
                        Text("Skipped: \(message.skipped.joined(separator: ", "))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(14)
                .background(Color(nsColor: .controlBackgroundColor))
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(Color(nsColor: .separatorColor).opacity(0.65), lineWidth: 1)
                )
                Spacer(minLength: 32)
            }
        }
    }
}

private struct FinderFolderGroup: Identifiable {
    let id: String
    let title: String
    let folderPath: String?
    let files: [ChatModifiedFile]
}

struct FinderChangesView: View {
    let files: [ChatModifiedFile]
    let runId: String?
    let onOpenFile: (String) -> Void
    let onRevealFile: (String) -> Void
    let onUndoRun: (String) -> Void

    @State private var gridMode: Bool = false

    private var groups: [FinderFolderGroup] {
        var addedByFolder: [String: [ChatModifiedFile]] = [:]
        var removed: [ChatModifiedFile] = []
        var uninstalled: [ChatModifiedFile] = []

        for file in files {
            switch file.action {
            case "move", "mkdir":
                let folder = file.destinationFolderPath
                addedByFolder[folder, default: []].append(file)
            case "uninstall_app":
                uninstalled.append(file)
            default:
                removed.append(file)
            }
        }

        var result: [FinderFolderGroup] = []
        for folder in addedByFolder.keys.sorted() {
            let label = folder.isEmpty ? "Home" : shortenHomePath(folder)
            result.append(
                FinderFolderGroup(
                    id: "dir:\(folder)",
                    title: label,
                    folderPath: folder.isEmpty ? nil : folder,
                    files: addedByFolder[folder] ?? []
                )
            )
        }
        if !uninstalled.isEmpty {
            result.append(
                FinderFolderGroup(
                    id: "uninstalled",
                    title: "Uninstalled Apps (Moved to Trash)",
                    folderPath: nil,
                    files: uninstalled
                )
            )
        }
        if !removed.isEmpty {
            result.append(
                FinderFolderGroup(
                    id: "removed",
                    title: "Removed Items (Undoable for 14 days)",
                    folderPath: nil,
                    files: removed
                )
            )
        }
        return result
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Mini Finder toolbar header
            HStack(spacing: 8) {
                Image(systemName: "macwindow")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("File Changes (\(files.count))")
                    .font(.caption.weight(.semibold))

                Spacer()

                Picker("", selection: $gridMode) {
                    Image(systemName: "list.bullet").tag(false)
                    Image(systemName: "square.grid.2x2").tag(true)
                }
                .pickerStyle(.segmented)
                .frame(width: 64)
                .controlSize(.mini)
                .help("Switch between Finder List and Icon view")

                if let runId {
                    Button("Undo") {
                        onUndoRun(runId)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(Color(nsColor: .windowBackgroundColor).opacity(0.9))

            Divider()

            VStack(alignment: .leading, spacing: 10) {
                ForEach(groups) { group in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            if let fpath = group.folderPath {
                                Button {
                                    onOpenFile(fpath)
                                } label: {
                                    HStack(spacing: 6) {
                                        FileIconView(path: fpath, size: 16)
                                        Text(group.title)
                                            .font(.caption.weight(.semibold))
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                }
                                .buttonStyle(.plain)
                                .help("Open folder in Finder")
                            } else {
                                Image(systemName: "trash")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(group.title)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text("\(group.files.count)")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Color.secondary.opacity(0.12))
                                .clipShape(Capsule())
                        }

                        if gridMode {
                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 104), spacing: 8)], spacing: 8) {
                                ForEach(group.files) { file in
                                    Button {
                                        onOpenFile(file.currentPath)
                                    } label: {
                                        VStack(spacing: 5) {
                                            FileIconView(path: file.currentPath, size: 36)
                                            Text(file.fileName)
                                                .font(.caption2.weight(.medium))
                                                .lineLimit(2)
                                                .multilineTextAlignment(.center)
                                            actionPill(file.action)
                                        }
                                        .frame(maxWidth: .infinity)
                                        .padding(8)
                                        .background(Color(nsColor: .controlBackgroundColor).opacity(0.75))
                                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                                    }
                                    .buttonStyle(.plain)
                                    .help("Click to open \(file.fileName)")
                                }
                            }
                            .padding(.leading, 8)
                        } else {
                            VStack(spacing: 4) {
                                ForEach(group.files) { file in
                                    HStack(spacing: 8) {
                                        Button {
                                            onOpenFile(file.currentPath)
                                        } label: {
                                            HStack(spacing: 8) {
                                                FileIconView(path: file.currentPath, size: 22)
                                                VStack(alignment: .leading, spacing: 1) {
                                                    Text(file.fileName)
                                                        .font(.caption.weight(.medium))
                                                        .lineLimit(1)
                                                    Text(rowSubtitle(file))
                                                        .font(.caption2)
                                                        .foregroundStyle(.secondary)
                                                        .lineLimit(1)
                                                        .truncationMode(.middle)
                                                }
                                            }
                                        }
                                        .buttonStyle(.plain)
                                        .help("Click to open \(file.fileName)")

                                        Spacer()

                                        actionPill(file.action)

                                        if file.sizeBytes > 0 {
                                            Text(formatBytes(file.sizeBytes))
                                                .font(.caption2.monospacedDigit())
                                                .foregroundStyle(.secondary)
                                        }

                                        Button {
                                            onRevealFile(file.currentPath)
                                        } label: {
                                            Image(systemName: "arrow.up.forward.square")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .help("Reveal in Finder")
                                        .accessibilityLabel("Reveal \(file.fileName) in Finder")
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 5)
                                    .background(Color(nsColor: .controlBackgroundColor).opacity(0.65))
                                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                                }
                            }
                            .padding(.leading, 12)
                        }
                    }
                }
            }
            .padding(10)
            .background(Color(nsColor: .textBackgroundColor).opacity(0.55))
        }
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .stroke(Color(nsColor: .separatorColor).opacity(0.75), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func actionPill(_ action: String) -> some View {
        let (label, color): (String, Color) = {
            switch action {
            case "mkdir": return ("New Folder", .green)
            case "move": return ("Moved", .blue)
            case "uninstall_app": return ("Uninstalled", .red)
            default: return ("Removed", .orange)
            }
        }()
        Text(label)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14))
            .clipShape(Capsule())
    }

    private func rowSubtitle(_ file: ChatModifiedFile) -> String {
        switch file.action {
        case "mkdir":
            return shortenHomePath(file.src)
        case "move":
            let fromDir = (file.src as NSString).deletingLastPathComponent
            return "from \(shortenHomePath(fromDir))"
        case "uninstall_app":
            return "Moved to macOS Trash"
        default:
            return "from \(shortenHomePath((file.src as NSString).deletingLastPathComponent))"
        }
    }
}

struct UndoHistoryView: View {
    @ObservedObject var store: MacSweepStore
    @State private var expandedRuns: Set<String> = []
    @State private var confirmSendToTrash: Bool = false
    @State private var confirmEmptyTrash: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Undo & History")
                        .font(.title.weight(.semibold))
                    Text("Removed files stay recoverable here for 14 days, then move to Finder Trash automatically.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Send All to Finder Trash") {
                    confirmSendToTrash = true
                }
                .disabled(store.isBusy || (store.history?.quarantineBytes ?? 0) == 0)

                Button("Empty Finder Trash", role: .destructive) {
                    confirmEmptyTrash = true
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .disabled(store.isBusy)
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 14)
            .confirmationDialog(
                "Move all recently cleaned items to Finder Trash?",
                isPresented: $confirmSendToTrash
            ) {
                Button("Move to Finder Trash", role: .destructive) {
                    Task { await store.purgeQuarantine(all: true) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Empty Finder Trash afterwards to free \(formatBytes(store.history?.quarantineBytes ?? 0)) of disk space immediately.")
            }
            .confirmationDialog(
                "Permanently empty Finder Trash?",
                isPresented: $confirmEmptyTrash
            ) {
                Button("Empty Finder Trash", role: .destructive) {
                    Task { await store.emptyFinderTrash() }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This permanently deletes everything currently in your Mac's Finder Trash and cannot be undone.")
            }

            Divider()

            let runs = store.history?.runs ?? []
            if runs.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "clock.arrow.circlepath")
                        .font(.system(size: 32))
                        .foregroundStyle(.secondary)
                    Text("No cleanup history yet")
                        .font(.headline)
                    Text("Every file removed or organized by MacSweep shows up here with one-click Undo.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 12) {
                        ForEach(runs) { run in
                            SurfaceCard(padding: 14) {
                                DisclosureGroup(
                                    isExpanded: Binding(
                                        get: { expandedRuns.contains(run.runId) },
                                        set: { isOpen in
                                            withAnimation(.easeInOut(duration: 0.2)) {
                                                if isOpen { expandedRuns.insert(run.runId) } else { expandedRuns.remove(run.runId) }
                                            }
                                        }
                                    )
                                ) {
                                    VStack(spacing: 6) {
                                        Divider().padding(.vertical, 6)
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
                                    }
                                } label: {
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text("\(run.formattedDate)  (\(run.itemCount) item\(run.itemCount == 1 ? "" : "s"))")
                                                .font(.body.weight(.semibold))
                                            Text(runSubtitle(run))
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
                    }
                    .padding(24)
                }
            }
        }
    }

    private func runSubtitle(_ run: RunRecord) -> String {
        let isMoveOnly = !run.items.isEmpty && run.items.allSatisfy { $0.action == "move" }
        if run.restorableCount == 0 {
            return "Cleared (\(formatBytes(run.totalBytes)) freed)"
        }
        if isMoveOnly {
            return "Organized Downloads  |  \(run.restorableCount) undoable move\(run.restorableCount == 1 ? "" : "s")"
        }
        return "\(formatBytes(run.totalBytes))  |  \(run.restorableCount) restorable"
    }

    private func itemStateLabel(_ state: String) -> String {
        switch state {
        case "restored": return "Restored"
        case "path_occupied": return "Already back"
        default: return "In Finder Trash"
        }
    }
}

struct SettingsView: View {
    @ObservedObject var store: MacSweepStore
    @State private var showAdvanced: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Settings")
                        .font(.title.weight(.semibold))
                    Text("Control automatic cleanup, protected folders, and local AI explanations.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }

                SurfaceCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Automatic Cleanup")
                            .font(.headline)
                        Toggle(
                            "Clean junk and deleted-app leftovers automatically in the background",
                            isOn: Binding(
                                get: { store.status?.launchAgentInstalled ?? false },
                                set: { enabled in Task { await store.setScheduleEnabled(enabled) } }
                            )
                        )
                        .disabled(store.isBusy)

                        Text("Watching \(store.status?.trackedApps ?? 0) apps. Auto-ejects and cleans .dmg installers after you install an app, and cleans hidden leftovers when you delete one.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                SurfaceCard {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Always Keep")
                                .font(.headline)
                            Spacer()
                            Button("Add File or Folder...") {
                                pickKeepPath()
                            }
                        }
                        let keeps = store.status?.keepPaths ?? []
                        if keeps.isEmpty {
                            Text("No custom folders added yet. Your code repos, passwords, movies, and AI folders are already protected automatically.")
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
                }

                SurfaceCard {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Local AI Explanations")
                            .font(.headline)
                        let models = store.status?.ollamaModels ?? []
                        if let autoModel = models.first {
                            Text("Using local Ollama (\(autoModel)) automatically.")
                                .font(.callout)
                            Text("Explains unfamiliar files in Review using only file names and sizes. Never deletes files on its own.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Ollama is not running locally. Start Ollama to enable automatic AI explanations.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                SurfaceCard {
                    DisclosureGroup("Advanced (Startup Items & Activity Log)", isExpanded: $showAdvanced) {
                        VStack(alignment: .leading, spacing: 14) {
                            Divider().padding(.top, 6)
                            Text("Background Startup Items")
                                .font(.callout.weight(.semibold))
                            let agents = store.status?.startupAgents ?? []
                            if agents.isEmpty {
                                Text("No third-party startup agents found.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            } else {
                                ForEach(agents) { agent in
                                    HStack(spacing: 10) {
                                        Image(systemName: agent.targetExists ? "checkmark.circle" : "exclamationmark.triangle")
                                            .foregroundStyle(agent.targetExists ? Color.secondary : Color.orange)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(agent.label).font(.caption.weight(.medium))
                                            Text(agent.program.isEmpty ? agent.name : shortenHomePath(agent.program))
                                                .font(.caption2)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                        }
                                        Spacer()
                                        Text(agent.targetExists ? "Active" : "Missing App")
                                            .font(.caption2)
                                            .foregroundStyle(agent.targetExists ? Color.secondary : Color.orange)
                                        Button("Disable") {
                                            Task { await store.disableStartupAgent(agent) }
                                        }
                                        .controlSize(.mini)
                                        .disabled(store.isBusy)
                                    }
                                }
                            }

                            Divider()
                            HStack {
                                Text("Recent Activity Log")
                                    .font(.callout.weight(.semibold))
                                Spacer()
                                Button("Refresh") {
                                    Task { await store.refreshStatusAndHistory() }
                                }
                                .controlSize(.mini)
                            }
                            let lines = store.status?.logTail ?? []
                            Text(lines.isEmpty ? "No background activity logged yet." : lines.joined(separator: "\n"))
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .font(.headline)
                }
            }
            .padding(24)
        }
    }

    private func pickKeepPath() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Always Keep"
        if panel.runModal() == .OK, let url = panel.url {
            Task { await store.addKeepPath(url.path) }
        }
    }
}
