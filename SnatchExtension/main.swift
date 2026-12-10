import Foundation
import NetworkExtension
import os.log

private let logger = Logger(subsystem: SharedConstants.extensionBundleID, category: "main")

autoreleasepool {
    logger.info("Starting Snatch Network System Extension (Filter + DNS Proxy + Native WireGuard)")
    ExtensionCore.shared.startIPCListener()
    NEProvider.startSystemExtensionMode()
}

dispatchMain()
