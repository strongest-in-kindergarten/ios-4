import SwiftUI
import UIKit
import RayCore

@MainActor final class FinderModel: ObservableObject {
    @Published var state: AppState
    @Published var message = "Ready"
    @Published var lines: [String] = []
    @Published var done = 0
    @Published var total = 0
    @Published var running = false
    @Published var stopRequested = false
    @Published var notice: String?
    let store: StateStore
    private let resolver = SystemResolver()
    private var task: Task<Void, Never>?, control: ProbeControl?, revision = 0
    private var storageError: String?
    private lazy var ledger = ScanLedger(state: state, store: store) { [weak self] display in
        Task { @MainActor in
            guard let self, display.revision >= self.revision else { return }
            self.revision = display.revision; self.state = display.state
            self.message = display.message; self.done = display.done; self.total = display.total; self.lines = display.lines
        }
    }
    private lazy var engine = ManagedXray(core: AppleXray(), resolver: resolver)
    private lazy var geoService = SystemGeoService(resolver: resolver)
    private lazy var coordinator = ScanCoordinator(engine: engine, ledger: ledger, store: store, geoService: geoService)
    init(store: StateStore = StateStore()) {
        self.store = store
        let loaded = store.load(); state = loaded.state; storageError = loaded.error; notice = loaded.error
    }
    func start() {
        guard !running else { return }
        guard storageError == nil else { notice = "Saved state is unreadable. It has not been overwritten; export or clear the app data before scanning."; return }
        let control = ProbeControl(); self.control = control; stopRequested = false; running = true
        task = Task {
            do {
                let report = try await coordinator.run(control: control)
                message = "Finished: \(report.results.count) newly verified"
            } catch { notice = error is CancellationError ? "Scan cancelled. Completed progress was saved." : error.localizedDescription }
            running = false; self.control = nil; task = nil
        }
    }
    func stopProbe() { control?.requestStop(); stopRequested = true }
    func cancel() { task?.cancel() }
    func save(_ settings: Settings) {
        guard !running, storageError == nil else { return }
        do { try ledger.updateSettings(settings) } catch { notice = "Settings could not be saved: \(error.localizedDescription)" }
    }
    func backfill() async {
        guard !running, storageError == nil else { return }
        let existing = ledger.snapshot().state.results
        guard existing.contains(where: { $0.country.isEmpty }) else { return }
        let updated = await Geo().fill(existing, service: geoService, deadline: Date().addingTimeInterval(6))
        try? ledger.countries(updated)
    }
    func exported(_ config: Config) -> String { Rename.link(config, sites: state.settings.sites) }
    var allLinks: String { state.results.map { exported($0) }.joined(separator: "\n") }
    func copy(_ text: String) { UIPasteboard.general.string = text; notice = "Copied to clipboard" }
}

@main struct RayFinderApp: App {
    @StateObject private var model = FinderModel()
    @Environment(\.scenePhase) private var phase
    var body: some Scene {
        WindowGroup {
            FinderView(model: model)
                .task { await model.backfill() }
                .onChange(of: phase) { value in if value == .background { model.cancel() } }
        }
    }
}

private struct FinderView: View {
    @ObservedObject var model: FinderModel
    @State private var showSettings = false
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("Manual proxy finder — experimental").font(.headline)
                    Text("Not yet validated end to end on a real device or public proxies.").font(.caption).foregroundStyle(.orange)
                    Text("Tests links inside this app. It does not create a device-wide VPN.").font(.footnote).foregroundStyle(.secondary)
                    if model.running {
                        if model.total > 0 { ProgressView(value: Double(min(model.done, model.total)), total: Double(model.total)) }
                        else { ProgressView() }
                        Text(model.message).font(.subheadline)
                        HStack {
                            Button("Stop probing") { model.stopProbe() }.disabled(model.stopRequested)
                            Spacer()
                            Button("Cancel scan", role: .destructive) { model.cancel() }
                        }
                        Text("Stop probing verifies the configs already found alive. Cancel stops the whole scan.").font(.caption).foregroundStyle(.secondary)
                    } else {
                        Button { model.start() } label: { Label("Start scan", systemImage: "play.fill") }
                        Text(model.message).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Section {
                    if model.state.results.isEmpty {
                        Text("No verified links yet.").foregroundStyle(.secondary)
                    } else {
                        HStack {
                            Button("Copy all") { model.copy(model.allLinks) }
                            Spacer()
                            ShareLink(item: model.allLinks) { Label("Share all", systemImage: "square.and.arrow.up") }
                        }
                        ForEach(model.state.results, id: \.id) { config in
                            ResultRow(config: config, exported: model.exported(config), copy: { model.copy(model.exported(config)) })
                        }
                    }
                } header: { Text("Verified links (\(model.state.results.count))") }
                if !model.state.lastReport.isEmpty || !model.lines.isEmpty || !model.state.lastError.isEmpty {
                    Section("Diagnostics") {
                        if !model.state.lastError.isEmpty { Text(model.state.lastError).foregroundStyle(.red) }
                        if !model.state.lastReport.isEmpty { Text(model.state.lastReport).font(.caption).textSelection(.enabled) }
                        if !model.lines.isEmpty {
                            DisclosureGroup("Scan log") { ForEach(Array(model.lines.enumerated()), id: \.offset) { _, line in Text(line).font(.caption) } }
                        }
                    }
                }
            }
            .navigationTitle("RayFinder")
            .toolbar { ToolbarItem(placement: .navigationBarTrailing) { Button("Settings") { showSettings = true }.disabled(model.running) } }
            .sheet(isPresented: $showSettings) { SettingsView(settings: model.state.settings) { model.save($0) } }
            .alert("RayFinder", isPresented: Binding(get: { model.notice != nil }, set: { if !$0 { model.notice = nil } })) {
                Button("OK", role: .cancel) { model.notice = nil }
            } message: { Text(model.notice ?? "") }
        }
    }
}

private struct ResultRow: View {
    let config: Config, exported: String, copy: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text(config.proto.uppercased()).font(.headline)
                if !Country.badge(config.country).isEmpty { Text(Country.badge(config.country)) }
                Spacer()
                Text("\(config.pingMs) ms").font(.caption).foregroundStyle(.secondary)
            }
            Text("\(config.host):\(config.port)").font(.subheadline).textSelection(.enabled)
            Text("\(config.speedKbps.isFinite ? String(format: "%.0f", config.speedKbps) : "—") kbps · \(config.sitesOk.joined(separator: ", "))").font(.caption).foregroundStyle(.secondary)
            HStack {
                Button("Copy", action: copy)
                Spacer()
                ShareLink(item: exported) { Label("Share", systemImage: "square.and.arrow.up") }
            }.font(.subheadline)
        }.padding(.vertical, 4)
    }
}

private struct SettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var settings: Settings
    @State private var sources: String
    @State private var sites: String
    @State private var error: String?
    let save: (Settings) -> Void
    init(settings: Settings, save: @escaping (Settings) -> Void) {
        _settings = State(initialValue: settings)
        _sources = State(initialValue: settings.sources.joined(separator: "\n"))
        _sites = State(initialValue: settings.sites.map { "\($0.label) | \($0.url) | \($0.match)" }.joined(separator: "\n"))
        self.save = save
    }
    var body: some View {
        NavigationStack {
            Form {
                Section("Scan limits") {
                    Stepper("Probe limit: \(settings.testCount)", value: $settings.testCount, in: 50...20000, step: 50)
                    Stepper("Maximum results: \(settings.maxResults)", value: $settings.maxResults, in: 10...500, step: 10)
                    Stepper("Minimum speed: \(settings.minSpeedKbps) kbps", value: $settings.minSpeedKbps, in: 50...5000, step: 50)
                    Stepper("Required sites: \(settings.minSitesOk)", value: $settings.minSitesOk, in: 1...max(1, settings.sites.count))
                    Toggle("Optional HTTPS stability check", isOn: $settings.requireStability)
                    if settings.requireStability {
                        Text("Experimental: this check requires a clean TLS close and may reject every result with some servers. No verification gates are bypassed.").font(.caption).foregroundStyle(.orange)
                    }
                    Text("This check currently fails closed and rejects all candidates when enabled.").font(.caption).foregroundStyle(.orange)
                }
                Section("Safety") {
                    Toggle("Block private addresses", isOn: $settings.blockPrivate)
                    Toggle("Use threat blocklist", isOn: $settings.useBlocklist)
                    Toggle("Allow unencrypted configs", isOn: $settings.allowUnencrypted)
                    Toggle("Allow insecure TLS", isOn: $settings.allowInsecure)
                }
                Section("Source URLs, one per line") {
                    TextEditor(text: $sources).frame(minHeight: 140).textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Section("Extra links") { TextEditor(text: $settings.extraLinks).frame(minHeight: 90).textInputAutocapitalization(.never).autocorrectionDisabled() }
                Section("Sites: label | URL | match text") {
                    TextEditor(text: $sites).frame(minHeight: 140).textInputAutocapitalization(.never).autocorrectionDisabled()
                }
            }
            .navigationTitle("Settings")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("Save") { commit() } }
            }
            .alert("Invalid settings", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) { Button("OK", role: .cancel) { error = nil } } message: { Text(error ?? "") }
        }
    }
    private func commit() {
        let parsed = Site.parse(sites)
        guard !parsed.isEmpty else { error = "Add at least one valid site with a URL and match text."; return }
        let urls = sources.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        guard !urls.isEmpty || !settings.extraLinks.isEmpty else { error = "Add a source URL or extra links."; return }
        settings.sources = urls; settings.sites = parsed; settings.minSitesOk = max(1, min(settings.minSitesOk, parsed.count))
        save(settings); dismiss()
    }
}
