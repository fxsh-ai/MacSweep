import Foundation

struct ScanPayload: Codable {
    let safeJunk: [FindingItem]
    let organize: [FindingItem]
    let review: [FindingItem]
    let warnings: [String]

    enum CodingKeys: String, CodingKey {
        case safeJunk = "safe_junk"
        case organize
        case review
        case warnings
    }
}

struct FindingItem: Codable, Identifiable, Hashable {
    let path: String
    let tier: String
    let action: String
    let destination: String?
    let suggestedAction: String?
    let suggestedDestination: String?
    let launchdLabel: String?
    let fingerprint: String
    let rule: String
    let reason: String
    let sizeBytes: Int64

    var id: String { "\(tier)|\(path)|\(rule)" }

    enum CodingKeys: String, CodingKey {
        case path, tier, action, destination, fingerprint, rule, reason
        case suggestedAction = "suggested_action"
        case suggestedDestination = "suggested_destination"
        case launchdLabel = "launchd_label"
        case sizeBytes = "size_bytes"
    }

    var fileName: String {
        URL(fileURLWithPath: path).lastPathComponent
    }
}

struct HistoryPayload: Codable {
    let quarantineBytes: Int64
    let runs: [RunRecord]

    enum CodingKeys: String, CodingKey {
        case quarantineBytes = "quarantine_bytes"
        case runs
    }
}

struct RunRecord: Codable, Identifiable {
    let runId: String
    let timestamp: Double
    let totalBytes: Int64
    let itemCount: Int
    let restorableCount: Int
    let undone: Bool
    let items: [HistoryItem]

    var id: String { runId }

    enum CodingKeys: String, CodingKey {
        case runId = "run_id"
        case timestamp
        case totalBytes = "total_bytes"
        case itemCount = "item_count"
        case restorableCount = "restorable_count"
        case undone
        case items
    }

    var formattedDate: String {
        let date = Date(timeIntervalSince1970: timestamp)
        let fmt = DateFormatter()
        fmt.dateStyle = .medium
        fmt.timeStyle = .short
        return fmt.string(from: date)
    }
}

struct HistoryItem: Codable, Identifiable {
    let src: String
    let dest: String?
    let action: String
    let rule: String
    let reason: String
    let sizeBytes: Int64
    let state: String
    let restorable: Bool

    var id: String { "\(src)|\(dest ?? "")|\(action)" }

    enum CodingKeys: String, CodingKey {
        case src, dest, action, rule, reason, state, restorable
        case sizeBytes = "size_bytes"
    }

    var fileName: String {
        URL(fileURLWithPath: src).lastPathComponent
    }
}

struct StatusPayload: Codable {
    let version: String
    let trackedApps: Int
    let pendingRemovedApps: Int
    let confirmedRemovedApps: Int
    let quarantinedRuns: Int
    let quarantineBytes: Int64
    let keepPaths: [String]
    let snoozedCount: Int
    let lastAutoRunAt: Double
    let launchAgentInstalled: Bool
    let ollamaModels: [String]
    let logTail: [String]

    enum CodingKeys: String, CodingKey {
        case version
        case trackedApps = "tracked_apps"
        case pendingRemovedApps = "pending_removed_apps"
        case confirmedRemovedApps = "confirmed_removed_apps"
        case quarantinedRuns = "quarantined_runs"
        case quarantineBytes = "quarantine_bytes"
        case keepPaths = "keep_paths"
        case snoozedCount = "snoozed_count"
        case lastAutoRunAt = "last_auto_run_at"
        case launchAgentInstalled = "launch_agent_installed"
        case ollamaModels = "ollama_models"
        case logTail = "log_tail"
    }
}

struct AdvicePayload: Codable {
    let model: String?
    let models: [String]
    let advice: [String: AdviceItem]
    let error: String?
}

struct AdviceItem: Codable {
    let path: String
    let verdict: String
    let confidence: String
    let summary: String
}

enum SidebarTab: String, CaseIterable, Identifiable {
    case scan = "Scan & Clean"
    case review = "Needs Review"
    case undo = "Undo & History"
    case settings = "Auto Upkeep"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .scan: return "magnifyingglass"
        case .review: return "questionmark.folder"
        case .undo: return "arrow.uturn.backward.circle"
        case .settings: return "gearshape"
        }
    }
}

func formatBytes(_ bytes: Int64) -> String {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .binary
    formatter.allowedUnits = [.useBytes, .useKB, .useMB, .useGB, .useTB]
    return formatter.string(fromByteCount: bytes)
}

func shortenHomePath(_ path: String) -> String {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    if path.hasPrefix(home) {
        return "~" + path.dropFirst(home.count)
    }
    return path
}
