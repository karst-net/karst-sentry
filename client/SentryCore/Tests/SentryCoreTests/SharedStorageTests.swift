// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the karst-sentry contributors.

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
        #expect(SharedStorage.reportedLog() === SharedStorage.reportedLog())
    }

    @Test func differentQueueAccessorsReturnDifferentInstances() {
        #expect(SharedStorage.uploadQueue() !== SharedStorage.reportedLog())
    }
}
