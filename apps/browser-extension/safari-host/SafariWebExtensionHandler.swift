import SafariServices
import Foundation

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private let daemonEndpoint = URL(string: "http://127.0.0.1:47891/v1/browser")!

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey]
        guard let payload = message,
              let bodyData = try? JSONSerialization.data(withJSONObject: payload),
              let token = readDaemonToken() else {
            finish(context: context, payload: ["status": "error", "code": "daemon_unreachable"])
            return
        }

        var req = URLRequest(url: daemonEndpoint)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.httpBody = bodyData

        let task = URLSession.shared.dataTask(with: req) { data, _, _ in
            guard let data,
                  let json = try? JSONSerialization.jsonObject(with: data) else {
                self.finish(context: context, payload: ["status": "error", "code": "bad_response"])
                return
            }
            self.finish(context: context, payload: json)
        }
        task.resume()
    }

    private func readDaemonToken() -> String? {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        guard let tokenUrl = base?.appendingPathComponent("wire-pass/daemon.token"),
              let raw = try? String(contentsOf: tokenUrl, encoding: .utf8) else {
            return nil
        }
        return raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func finish(context: NSExtensionContext, payload: Any) {
        let response = NSExtensionItem()
        response.userInfo = [SFExtensionMessageKey: payload]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
