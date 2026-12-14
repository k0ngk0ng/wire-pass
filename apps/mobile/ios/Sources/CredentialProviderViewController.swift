import AuthenticationServices
import UIKit

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let keyStore = SecureEnclaveKeyStore()

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        guard let first = serviceIdentifiers.first else {
            extensionContext.cancelRequest(
                withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue)
            )
            return
        }
        _ = first.identifier
    }

    func provideSelectedCredential(username: String, password: String) {
        let credential = ASPasswordCredential(user: username, password: password)
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }

    func unlockDeviceKeyForDailyAutofill() -> String? {
        try? keyStore.loadPrivateKey(reason: "Authenticate to decrypt daily wire-pass entry")
    }
}
