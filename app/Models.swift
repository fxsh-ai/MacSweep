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
    let displayName: String?
    let whatItIs: String?
    let ifDeleted: String?
    let riskLevel: String?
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
        case displayName = "display_name"
        case whatItIs = "what_it_is"
        case ifDeleted = "if_deleted"
        case riskLevel = "risk_level"
        case suggestedAction = "suggested_action"
        case suggestedDestination = "suggested_destination"
        case launchdLabel = "launchd_label"
        case sizeBytes = "size_bytes"
    }

    var fileName: String {
        URL(fileURLWithPath: path).lastPathComponent
    }

    var title: String {
        if let name = displayName, !name.isEmpty { return name }
        return fileName
    }

    var reviewCategory: ReviewCategory {
        switch rule {
        case "unused_app":
            return .unusedApps
        case "exact_duplicate_file", "duplicate_heic_jpeg", "duplicate_desktop_app":
            return .duplicates
        case "large_downloads_media", "large_old_file":
            return .largeFiles
        default:
            return .leftovers
        }
    }
}

enum ReviewCategory: String, CaseIterable, Identifiable {
    case all = "All"
    case unusedApps = "Unused Apps"
    case largeFiles = "Large Files"
    case duplicates = "Duplicates"
    case leftovers = "Leftovers"
    case snoozed = "Snoozed"

    var id: String { rawValue }
}

struct SnoozedItem: Codable, Identifiable {
    let fingerprint: String
    let path: String
    let title: String
    let rule: String
    let until: Double

    var id: String { fingerprint }

    var daysRemaining: Int {
        max(1, Int(ceil((until - Date().timeIntervalSince1970) / 86400.0)))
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

struct StartupAgentItem: Codable, Identifiable {
    let path: String
    let name: String
    let label: String
    let program: String
    let targetExists: Bool

    var id: String { path }

    enum CodingKeys: String, CodingKey {
        case path, name, label, program
        case targetExists = "target_exists"
    }
}

struct StatusPayload: Codable {
    let version: String
    let trackedApps: Int
    let pendingRemovedApps: Int
    let confirmedRemovedApps: Int
    let quarantinedRuns: Int
    let quarantineBytes: Int64
    let diskTotalBytes: Int64?
    let diskUsedBytes: Int64?
    let diskFreeBytes: Int64?
    let keepPaths: [String]
    let snoozedCount: Int
    let snoozedItems: [SnoozedItem]?
    let lastAutoRunAt: Double
    let launchAgentInstalled: Bool
    let startupAgents: [StartupAgentItem]?
    let ollamaModels: [String]
    let logTail: [String]

    enum CodingKeys: String, CodingKey {
        case version
        case trackedApps = "tracked_apps"
        case pendingRemovedApps = "pending_removed_apps"
        case confirmedRemovedApps = "confirmed_removed_apps"
        case quarantinedRuns = "quarantined_runs"
        case quarantineBytes = "quarantine_bytes"
        case diskTotalBytes = "disk_total_bytes"
        case diskUsedBytes = "disk_used_bytes"
        case diskFreeBytes = "disk_free_bytes"
        case keepPaths = "keep_paths"
        case snoozedCount = "snoozed_count"
        case snoozedItems = "snoozed_items"
        case lastAutoRunAt = "last_auto_run_at"
        case launchAgentInstalled = "launch_agent_installed"
        case startupAgents = "startup_agents"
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
    let whatItIs: String?
    let riskIfDeleted: String?
    let summary: String
    let model: String?

    enum CodingKeys: String, CodingKey {
        case path, verdict, confidence, summary, model
        case whatItIs = "what_it_is"
        case riskIfDeleted = "risk_if_deleted"
    }
}

struct AgentStepItem: Codable, Identifiable {
    let tool: String
    let summary: String
    let detail: String

    var id: String { "\(tool)|\(summary)|\(detail)" }
}

struct ChatModifiedFile: Codable, Identifiable {
    let action: String
    let src: String
    let dest: String?
    let fileName: String
    let sizeBytes: Int64
    let kind: String?

    var id: String { "\(action)|\(src)|\(dest ?? "")" }

    var currentPath: String {
        if let d = dest, FileManager.default.fileExists(atPath: d) { return d }
        return src
    }

    var destinationFolderPath: String {
        if action == "mkdir" {
            return (src as NSString).deletingLastPathComponent
        }
        if action == "move", let d = dest {
            return (d as NSString).deletingLastPathComponent
        }
        return ""
    }

    enum CodingKeys: String, CodingKey {
        case action, src, dest, kind
        case fileName = "file_name"
        case sizeBytes = "size_bytes"
    }
}

struct ChatMessageItem: Codable, Identifiable {
    let id: String
    let role: String
    let content: String
    let timestamp: Double
    let modifiedFiles: [ChatModifiedFile]
    let skipped: [String]
    let agentSteps: [AgentStepItem]?
    let runId: String?
    let model: String?

    enum CodingKeys: String, CodingKey {
        case id, role, content, timestamp, skipped, model
        case modifiedFiles = "modified_files"
        case agentSteps = "agent_steps"
        case runId = "run_id"
    }
}

struct ChatConversation: Codable, Identifiable {
    let id: String
    let title: String
    let createdAt: Double
    let updatedAt: Double
    let messages: [ChatMessageItem]

    enum CodingKeys: String, CodingKey {
        case id, title, messages
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }
}

struct ChatsListPayload: Codable {
    let chats: [ChatConversation]
}

struct ChatTurnPayload: Codable {
    let chat: ChatConversation?
    let appliedCount: Int?
    let runId: String?
    let error: String?

    enum CodingKeys: String, CodingKey {
        case chat, error
        case appliedCount = "applied_count"
        case runId = "run_id"
    }
}

enum SidebarTab: String, CaseIterable, Identifiable {
    case scan = "Smart Scan"
    case review = "Review"
    case askAI = "Ask AI"
    case undo = "Undo & History"
    case settings = "Settings"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .scan: return "magnifyingglass"
        case .review: return "questionmark.folder"
        case .askAI: return "cpu"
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
