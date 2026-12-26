// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

import Foundation
import Testing
@testable import SentryCore

struct SharedStorageTests {
    // Proves the actual fix for karst-sentry#18's contributing race:
    // every caller within a process must get back the *same*
    // `DurableQueue` instance for a given file, so they share its one
    // `lock` -- not a fresh instance (and so a fresh, uncoordinated
    // lock) per call.
    @Test func eachQueueAccessorReturnsTheSameInstanceEveryCall() {
        #expect(SharedStorage.dnsQueue() === SharedStorage.dnsQueue())
        #expect(SharedStorage.flowQueue() === SharedStorage.flowQueue())
        #expect(SharedStorage.uploadQueue() === SharedStorage.uploadQueue())
    }

    static func mode(_ path: String) -> Int? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let mode = attrs[.posixPermissions] as? NSNumber else { return nil }
        return mode.intValue & 0o777
    }

    // Review of 2026-12-24: the directory was 0o755, so any local
    // account could list it and read the queues inside. It must come
    // out root-only (owner-only; the real one's owner is root) both
    // when it's created and when an earlier build already made it
    // 0o755.
    @Test func ensureRootOnlyDirectoryCreatesItOwnerOnly() {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("karst-sentry-dir-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        SharedStorage.ensureRootOnlyDirectory(dir)

        #expect(Self.mode(dir.path) == 0o700)
    }

    @Test func ensureRootOnlyDirectoryTightensAnExistingWorldReadableOne() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("karst-sentry-dir-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        #expect(Self.mode(dir.path) == 0o755)

        SharedStorage.ensureRootOnlyDirectory(dir)

        #expect(Self.mode(dir.path) == 0o700)
    }
}
