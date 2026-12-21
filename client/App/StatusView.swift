// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import SwiftUI

struct StatusView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Network activity reporting is active")
                .font(.headline)

            Text("""
            This Mac reports what it connects to (domains, data volume) to \
            a monitoring service controlled by this device's administrator. \
            Turning this off requires administrator authentication -- it \
            cannot be done from a standard user account.
            """)
            .fixedSize(horizontal: false, vertical: true)

            Text("This app does not display what has been reported.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            Text("Source: github.com/karst-net/karst-sentry")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding()
        .frame(width: 320)
    }
}

#Preview {
    StatusView()
}
