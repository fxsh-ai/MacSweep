import AppKit
import SwiftUI
import UserNotifications

@main
enum MacSweepEntrypoint {
    static func main() {
        let args = CommandLine.arguments
        if let idx = args.firstIndex(of: "--notify"), idx + 2 < args.count {
            let title = args[idx + 1]
            let body = args[idx + 2]
            exit(postNotificationFromCLI(title: title, body: body) ? 0 : 1)
        }
        MacSweepApp.main()
    }
}

private final class HeadlessNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}

private func postNotificationFromCLI(title: String, body: String) -> Bool {
    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)

    let center = UNUserNotificationCenter.current()
    let delegate = HeadlessNotificationDelegate()
    center.delegate = delegate

    var finished = false
    var succeeded = false

    func enqueue() {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: content,
            trigger: nil
        )
        center.add(request) { error in
            DispatchQueue.main.async {
                succeeded = (error == nil)
                finished = true
            }
        }
    }

    center.getNotificationSettings { settings in
        switch settings.authorizationStatus {
        case .denied:
            DispatchQueue.main.async {
                succeeded = false
                finished = true
            }
        case .notDetermined:
            center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
                if granted {
                    enqueue()
                } else {
                    DispatchQueue.main.async {
                        succeeded = false
                        finished = true
                    }
                }
            }
        default:
            enqueue()
        }
    }

    let deadline = Date(timeIntervalSinceNow: 5.0)
    while !finished && Date() < deadline {
        RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.05))
    }
    if succeeded {
        RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.15))
    }
    _ = delegate
    return succeeded
}

struct MacSweepApp: App {
    @StateObject private var store = MacSweepStore()

    var body: some Scene {
        Window("MacSweep", id: "main") {
            MainWindowView(store: store)
        }
        .defaultSize(width: 960, height: 640)

        MenuBarExtra {
            MenuBarContentView(store: store)
        } label: {
            if store.reviewCount > 0 {
                Label("\(store.reviewCount)", systemImage: "folder.badge.gearshape")
            } else {
                Image(systemName: "folder.badge.gearshape")
            }
        }
        .menuBarExtraStyle(.window)
    }
}

struct MenuBarContentView: View {
    @ObservedObject var store: MacSweepStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("MacSweep")
                    .font(.headline)
                Spacer()
                Text(store.status?.launchAgentInstalled == true ? "Auto On" : "Auto Off")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Divider()

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Safe junk")
                    Spacer()
                    Text("\(store.safeJunkCount) (\(formatBytes(store.safeJunkBytes)))")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                HStack {
                    Text("Questions for you")
                    Spacer()
                    Text("\(store.reviewCount)")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                HStack {
                    Text("Recently cleaned")
                    Spacer()
                    Text(formatBytes(store.history?.quarantineBytes ?? 0))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
            }
            .font(.callout)

            if store.isBusy {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(store.busyLabel)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Button {
                Task { await store.runScan() }
            } label: {
                Label("Scan Now", systemImage: "magnifyingglass")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(store.isBusy)

            Button {
                Task { await store.cleanSafeJunk() }
            } label: {
                Label("Clean Safe Junk", systemImage: "trash")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(store.isBusy || (store.safeJunkCount == 0 && store.organizeCount == 0))

            Button {
                Task { await store.undoLast() }
            } label: {
                Label("Undo Last Run", systemImage: "arrow.uturn.backward")
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(store.isBusy || store.restorableRunCount == 0)

            Divider()

            Button {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "main")
            } label: {
                Label(
                    store.reviewCount > 0 ? "Review \(store.reviewCount) Item(s)" : "Open MacSweep Window",
                    systemImage: store.reviewCount > 0 ? "tray.full" : "macwindow"
                )
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Button("Quit MacSweep") {
                NSApp.terminate(nil)
            }
            .keyboardShortcut("q")
        }
        .padding(14)
        .frame(width: 270)
        .task {
            if store.status == nil {
                await store.refreshStatusAndHistory()
            }
        }
    }
}
