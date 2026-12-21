// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import AppKit

// `.accessory`: no Dock icon, no Cmd-Tab entry -- set here rather than
// via an Info.plist LSUIElement key so this stays true however the
// executable ends up bundled. Matches karst-net/karst's
// packaging/macos/KarstStatus/Sources/KarstStatus/main.swift exactly.
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
