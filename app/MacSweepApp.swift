import AppKit
import SwiftUI

@main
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
