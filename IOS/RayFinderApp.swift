import SwiftUI
import RayCore

// Deliberately a development shell: do not present untested links as verified.
@main struct RayFinderApp: App {
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                VStack(alignment: .leading, spacing: 20) {
                    Text("RayFinder").font(.largeTitle.bold())
                    Text("Development build").font(.headline)
                    Text("The finder and traffic verification are not ready yet. This build validates the iOS proxy core.").foregroundStyle(.secondary)
                    Text("Manual finder only. No device-wide VPN.").font(.footnote)
                    Spacer()
                }.padding().navigationTitle("RayFinder")
            }
        }
    }
}
