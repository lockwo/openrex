import SwiftUI
import WebKit

private struct Server: Identifiable {
    var id: String { url.absoluteString }
    let url: URL

    init?(_ text: String) {
        let address = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !address.contains("\\"),
              var c = URLComponents(string: address),
              let scheme = c.scheme?.lowercased(),
              let host = c.host?.lowercased(), !host.isEmpty,
              c.user == nil, c.password == nil, c.query == nil, c.fragment == nil,
              c.percentEncodedPath == "" || c.percentEncodedPath == "/",
              c.rangeOfPort == nil || c.port != nil,
              c.port.map({ (1...65535).contains($0) }) ?? true,
              scheme == "https" || (scheme == "http" &&
                  ["localhost", "127.0.0.1", "[::1]", "::1"].contains(host)) else { return nil }
        c.scheme = scheme
        c.host = host
        if c.port == (scheme == "https" ? 443 : 80) { c.port = nil }
        c.path = ""
        guard let url = c.url else { return nil }
        self.url = url
    }

    func allows(_ other: URL?) -> Bool {
        guard let other, other.user == nil, other.password == nil,
              let scheme = url.scheme?.lowercased(),
              scheme == other.scheme?.lowercased(),
              url.host?.lowercased() == other.host?.lowercased() else { return false }
        let standard = scheme == "https" ? 443 : 80
        return (other.port ?? standard) == (url.port ?? standard)
    }
}

private struct Bookmark: Codable, Identifiable {
    let origin: String
    let name: String
    var id: String { origin }
}

// A rex://pair link in Rex's form: a= is the server's tunnel address
// ("rx..."), n= what the server calls itself, t= the window's one-time token.
// It names no web address, so the person also gives the server's URL.
private struct PairingLink {
    let name: String
    let token: String

    init?(_ text: String) {
        guard let c = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              c.scheme?.lowercased() == "rex", c.host?.lowercased() == "pair" else { return nil }
        let items = c.queryItems ?? []
        func value(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }
        guard value("a")?.hasPrefix("rx") == true,
              let token = value("t"), !token.isEmpty, token.utf8.count <= 256 else { return nil }
        self.token = token
        name = String((value("n") ?? "").filter { !$0.isNewline && !($0.asciiValue.map { $0 < 32 } ?? false) }.prefix(64))
    }
}

private struct PairAnswer: Decodable {
    let state: String?
    let code: String?
    let server: String?
    let error: String?
}

// Pairs this device as the web client does with a server started with
// --browser-pairing (OpenRex only): it asks the server's web address with a
// key of its own as the bearer credential and the link's token, shows the
// code the server streams back, and once the owner allows it, the key is
// this device's credential.
private enum Pairing {
    struct Failure: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }

    // This device sends its key only to the address it asked.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }
    private static let session = URLSession(configuration: .ephemeral)

    @MainActor static var deviceName: String {
        #if os(iOS)
        let name = UIDevice.current.name
        #else
        let name = ProcessInfo.processInfo.hostName.split(separator: ".").first.map(String.init) ?? ""
        #endif
        return String(name.prefix(64))
    }

    // The server's reason, as a sentence.
    private static func sentence(_ reason: String?) -> String? {
        guard let reason, let first = reason.first else { return nil }
        return first.uppercased() + reason.dropFirst() + (reason.hasSuffix(".") ? "" : ".")
    }

    // ask returns the server's name once the owner allows this device and
    // throws with the server's reason otherwise. onCode gets the code to
    // show and the server's name.
    @MainActor
    static func ask(_ server: Server, token: String, key: String,
                    onCode: (_ code: String, _ server: String?) -> Void) async throws -> String? {
        var request = URLRequest(url: server.url.appendingPathComponent("api/pair"))
        request.httpMethod = "POST"
        request.timeoutInterval = 6 * 60
        request.httpShouldHandleCookies = false
        request.setValue("Bearer " + key, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(["token": token, "name": deviceName])
        let (bytes, response) = try await session.bytes(for: request, delegate: NoRedirects())
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        // A server without --browser-pairing, or a Rex server, asks for its
        // credential instead.
        if status == 401 || status == 404 {
            throw Failure("This server doesn't let devices pair at its web address. Start it with --browser-pairing, or connect with its access token.")
        }
        for try await line in bytes.lines {
            guard let answer = try? JSONDecoder().decode(PairAnswer.self, from: Data(line.utf8)) else { continue }
            switch (status, answer.state) {
            case (200, "waiting"?):
                if let code = answer.code { onCode(code, answer.server) }
            case (200, "paired"?):
                return answer.server
            default:
                throw Failure(sentence(answer.error) ?? (status == 200 ? "The server did not pair this device." : "The server returned HTTP \(status)."))
            }
        }
        throw Failure(status == 200 ? "The server stopped answering before its owner did." : "The server returned HTTP \(status).")
    }
}

// The key a paired device presents as its credential, one per server, kept
// in the Keychain on this device only.
private enum DeviceKeys {
    private static let service = "io.github.lockwo.openrex.device"
    private static func query(_ origin: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: origin]
    }
    static func key(for origin: String) -> String? {
        var q = query(origin)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }
    static func save(_ key: String, for origin: String) -> Bool {
        remove(origin)
        var q = query(origin)
        q[kSecValueData as String] = Data(key.utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }
    static func remove(_ origin: String) { SecItemDelete(query(origin) as CFDictionary) }
    static func generate() -> String? {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

private struct SessionRow: Decodable, Identifiable, Equatable {
    let id, label: String
    let live, exited, working, blocked: Int

    var valid: Bool {
        (1...128).contains(id.utf8.count) && label.utf8.count <= 512 &&
        [live, exited, working, blocked].allSatisfy { (0...1_000_000).contains($0) } &&
        working + blocked <= live
    }
    var activity: String {
        var parts = ["\(live) live"]
        if working > 0 { parts.append("\(working) working") }
        if blocked > 0 { parts.append("\(blocked) blocked") }
        if exited > 0 { parts.append("\(exited) exited") }
        return parts.joined(separator: ", ")
    }
}

private struct Summary: Decodable, Equatable {
    let kind: String
    let total: Int
    let sessions: [SessionRow]?
    let selected: String?
    var valid: Bool {
        guard kind == "openrex.workspace.v1", total >= 0 else { return false }
        guard let sessions else { return selected == nil && total == 0 }
        let ids = Set(sessions.map(\.id))
        return sessions.count == min(total, 512) && ids.count == sessions.count &&
            sessions.allSatisfy(\.valid) && (selected.map(ids.contains) ?? true)
    }
}

// What the workspace asks this app to open for client.url.open: a link, or
// a file it downloaded from the server's computer.
private struct OpenRequest: Decodable {
    let kind: String
    let url: String?
    let file: String?
    let data: String?
}

// Opens links and files as Rex's app does. Web and mail links open
// directly. A link that launches another app asks first, unless its scheme
// and app were trusted with Always Open. A file downloaded from the
// server's computer opens directly only when its type can just be viewed;
// any other is shown in Finder once the person agrees, and never opened.
@MainActor
private enum Opener {
    #if os(macOS)
    static let machine = "Mac"
    #else
    static let machine = "device"
    #endif
    private static let trustKey = "trustedLinkApps"
    private static var trusted: [String] {
        get { UserDefaults.standard.stringArray(forKey: trustKey) ?? [] }
        set { UserDefaults.standard.set(newValue, forKey: trustKey) }
    }

    enum Choice { case open, always, cancel, reveal }

    static func link(_ url: URL, from view: WKWebView) async -> String? {
        let scheme = url.scheme?.lowercased() ?? ""
        // The workspace downloads a file link's file and hands over the
        // copy: a file link here would name an app or script on this Mac.
        if scheme == "file" { return "OpenRex refused the request." }
        if ["http", "https", "mailto"].contains(scheme) {
            return await system(url) ? nil : "The system couldn't open the link."
        }
        #if os(macOS)
        guard let app = NSWorkspace.shared.urlForApplication(toOpen: url) else {
            return "No app is set to open \(scheme): links."
        }
        let appName = FileManager.default.displayName(atPath: app.path)
        let key = scheme + " " + (Bundle(url: app)?.bundleIdentifier ?? app.path)
        #else
        let appName = "another app"
        let key = scheme
        #endif
        if !trusted.contains(key) {
            switch await ask(title: "Open this link in \(appName)?",
                             detail: "\(url.absoluteString)\n\nLinks that open other apps need confirmation.",
                             buttons: [("Open", .open), ("Always Open", .always), ("Cancel", .cancel)], in: view) {
            case .open: break
            case .always: trusted.append(key)
            default: return "the link was not opened"
            }
        }
        return await system(url) ? nil : "The system couldn't open the link."
    }

    // Types that open in a viewer and run nothing, as the web client's
    // viewType lists them.
    static func viewOnly(_ name: String) -> Bool {
        ["txt", "log", "md", "csv", "json", "yaml", "yml", "pdf", "png", "jpg", "jpeg", "gif", "webp", "mp3", "wav", "mp4", "webm"]
            .contains((name as NSString).pathExtension.lowercased())
    }

    static func file(_ name: String, _ data: Data, from view: WKWebView) async -> String? {
        var safe = (name as NSString).lastPathComponent.filter { !$0.isNewline && $0 != ":" }
        if safe.isEmpty || safe.hasPrefix(".") { safe = "download" + safe }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("OpenRex Downloads", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        var copy = dir.appendingPathComponent(safe)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try data.write(to: copy, options: .atomic)
            #if os(macOS)
            // Quarantine: the copy came from another computer, so
            // Gatekeeper checks it as it checks a download.
            var values = URLResourceValues()
            values.quarantineProperties = ["LSQuarantineType": "LSQuarantineTypeOtherDownload", "LSQuarantineAgentName": "OpenRex"]
            try copy.setResourceValues(values)
            #endif
        } catch {
            return "Couldn't save a copy of \(safe): \(error.localizedDescription)"
        }
        if !viewOnly(safe) {
            #if os(macOS)
            let detail = "It came from the server's computer. OpenRex doesn't open files of this type, because opening one could run code on this \(machine)."
            let buttons: [(String, Choice)] = [("Show in Finder", .reveal), ("Cancel", .cancel)]
            guard await ask(title: "Show “\(safe)” in Finder?", detail: detail, buttons: buttons, in: view) == .reveal else {
                return "the file was not opened"
            }
            NSWorkspace.shared.activateFileViewerSelecting([copy])
            return nil
            #else
            let detail = "It came from the server's computer, and OpenRex doesn't open files of this type."
            let buttons: [(String, Choice)] = [("Share", .open), ("Cancel", .cancel)]
            guard await ask(title: "Share “\(safe)”?", detail: detail, buttons: buttons, in: view) == .open else {
                return "the file was not opened"
            }
            #endif
        }
        #if os(macOS)
        return NSWorkspace.shared.open(copy) ? nil : "The system couldn't open \(safe)."
        #else
        guard let top = topController(view) else { return "OpenRex has no window to show \(safe) in." }
        let sheet = UIActivityViewController(activityItems: [copy], applicationActivities: nil)
        sheet.popoverPresentationController?.sourceView = view
        sheet.popoverPresentationController?.sourceRect = CGRect(x: view.bounds.midX, y: view.bounds.midY, width: 0, height: 0)
        top.present(sheet, animated: true)
        return nil
        #endif
    }

    private static func system(_ url: URL) async -> Bool {
        #if os(macOS)
        return NSWorkspace.shared.open(url)
        #else
        return await UIApplication.shared.open(url)
        #endif
    }

    #if os(iOS)
    private static func topController(_ view: UIView) -> UIViewController? {
        var top = view.window?.rootViewController
        while let next = top?.presentedViewController { top = next }
        return top
    }
    #endif

    private static func ask(title: String, detail: String, buttons: [(String, Choice)], in view: WKWebView) async -> Choice {
        await withCheckedContinuation { done in
            #if os(macOS)
            let alert = NSAlert()
            alert.messageText = title
            alert.informativeText = detail
            for (label, _) in buttons { alert.addButton(withTitle: label) }
            let answer = { (r: NSApplication.ModalResponse) in
                let i = r.rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
                done.resume(returning: buttons.indices.contains(i) ? buttons[i].1 : .cancel)
            }
            if let window = view.window { alert.beginSheetModal(for: window, completionHandler: answer) }
            else { answer(alert.runModal()) }
            #else
            guard let top = topController(view) else { done.resume(returning: .cancel); return }
            let alert = UIAlertController(title: title, message: detail, preferredStyle: .alert)
            for (label, choice) in buttons {
                alert.addAction(UIAlertAction(title: label, style: choice == .cancel ? .cancel : .default) { _ in done.resume(returning: choice) })
            }
            top.present(alert, animated: true)
            #endif
        }
    }
}

@MainActor
private final class Host: NSObject, ObservableObject, Identifiable, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler, WKScriptMessageHandlerWithReply {
    let server: Server
    let view: WKWebView
    let id = UUID()
    @Published private(set) var summary: Summary?
    @Published private(set) var status = "Connecting"
    // Why the server's address could not be reached, when it could not.
    @Published private(set) var unreachable: String?
    private var committed = false

    init(_ server: Server, credential: String? = nil) {
        self.server = server
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        view = WKWebView(frame: .zero, configuration: config)
        super.init()
        config.userContentController.add(self, name: "workspaceSummary")
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "openLink")
        view.navigationDelegate = self
        view.uiDelegate = self
        var start = URLComponents(url: server.url, resolvingAgainstBaseURL: false)
        if let credential {
            start?.path = "/"
            start?.percentEncodedFragment = "token=" + credential
        }
        view.load(URLRequest(url: start?.url ?? server.url))
    }

    func close() {
        committed = false
        view.configuration.userContentController.removeScriptMessageHandler(forName: "workspaceSummary")
        view.configuration.userContentController.removeScriptMessageHandler(forName: "openLink", contentWorld: .page)
        view.navigationDelegate = nil
        view.uiDelegate = nil
        view.stopLoading()
        view.removeFromSuperview()
    }

    // Only the workspace page of this server, in its main frame, may send.
    private func trusted(_ message: WKScriptMessage) -> Bool {
        let frame = message.frameInfo
        let security = frame.securityOrigin
        return committed && message.webView === view && frame.isMainFrame &&
            server.allows(view.url) && server.allows(frame.request.url) &&
            security.protocol.lowercased() == server.url.scheme &&
            security.host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased() ==
                server.url.host?.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased() &&
            (security.port == 0 ? (security.protocol == "https" ? 443 : 80) : security.port) ==
                (server.url.port ?? (server.url.scheme == "https" ? 443 : 80))
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard trusted(message),
              let text = message.body as? String, text.utf8.count <= 512 * 1024,
              let value = try? JSONDecoder().decode(Summary.self, from: Data(text.utf8)), value.valid else { return }
        if value != summary { summary = value }
        let next = value.sessions == nil ? "Not authenticated or offline" : "Connected"
        if next != status { status = next }
    }

    // client.url.open, handed over by the workspace: it answers with
    // {"ok":true} or {"ok":false,"message":...} once the link or file opened
    // or the person declined.
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        func reply(_ problem: String?) {
            let body: [String: Any] = problem.map { ["ok": false, "message": $0] } ?? ["ok": true]
            let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data("{\"ok\":false}".utf8)
            replyHandler(String(decoding: data, as: UTF8.self), nil)
        }
        guard trusted(message), let text = message.body as? String, text.utf8.count <= 160 << 20,
              let request = try? JSONDecoder().decode(OpenRequest.self, from: Data(text.utf8)),
              request.kind == "openrex.open.v1" else { reply("OpenRex refused the request."); return }
        let view = self.view
        Task { @MainActor in
            if let link = request.url {
                guard let url = URL(string: link), url.scheme != nil else { reply("\(link) isn't a URL OpenRex can open."); return }
                reply(await Opener.link(url, from: view))
            } else if let name = request.file, let encoded = request.data, let data = Data(base64Encoded: encoded) {
                reply(await Opener.file(name, data, from: view))
            } else {
                reply("OpenRex refused the request.")
            }
        }
    }

    func select(_ id: String) {
        guard committed, server.allows(view.url), summary?.sessions?.contains(where: { $0.id == id }) == true else { return }
        view.callAsyncJavaScript("""
            if (document.getElementById('account')?.dataset.online !== 'true') return;
            for (const b of document.querySelectorAll('#sessions button[data-session]')) {
                if (b.dataset.session === id) { b.click(); return; }
            }
            """, arguments: ["id": id], in: nil, in: .defaultClient, completionHandler: nil)
    }

    private func reset(_ message: String, unreachable: String? = nil) {
        committed = false
        summary = nil
        status = message
        self.unreachable = unreachable
    }

    func webView(_ view: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) { reset("Connecting") }
    func webView(_ view: WKWebView, didCommit navigation: WKNavigation!) {
        committed = server.allows(view.url)
        status = "Awaiting sign-in"
    }

    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(action.targetFrame != nil && server.allows(action.request.url)
                        ? .allow : .cancel)
    }

    func webView(_ view: WKWebView, decidePolicyFor response: WKNavigationResponse,
                 decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        decisionHandler(server.allows(response.response.url) && response.canShowMIMEType
                        ? .allow : .cancel)
    }

    func webView(_ view: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        nil
    }

    func webView(_ view: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!,
                 withError error: Error) {
        let code = (error as NSError).code
        guard code != NSURLErrorCancelled else { return }
        // The server opens no HTTP listener unless one is configured.
        if code == NSURLErrorCannotConnectToHost, server.url.scheme == "http", let host = server.url.host {
            let bracketed = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
            let address = "\(bracketed):\(server.url.port ?? 80)"
            let message = "Nothing answers at \(address). Start OpenRex with --http-listen \(address)."
            reset(message, unreachable: message)
        } else {
            reset(error.localizedDescription)
        }
    }

    func webView(_ view: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled { reset(error.localizedDescription) }
    }

    func webViewWebContentProcessDidTerminate(_ view: WKWebView) {
        reset("The web view stopped. Disconnect and reconnect to the server.")
    }
}

#if os(macOS)
private typealias PlatformView = NSViewRepresentable
private typealias ViewContainer = NSView
#else
private typealias PlatformView = UIViewRepresentable
private typealias ViewContainer = UIView
#endif

// Keep every loaded view attached so it can receive updates. Hide the native
// view itself, not just its SwiftUI pixels: WebKit owns a separate AX tree.
private struct Browsers: PlatformView {
    let hosts: [String: Host]
    let active: String?

    private func update(_ container: ViewContainer) {
        for (origin, host) in hosts {
            let view = host.view
            if view.superview !== container {
                view.frame = container.bounds
                #if os(macOS)
                view.autoresizingMask = [.width, .height]
                #else
                view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
                #endif
                container.addSubview(view)
            }
            let hidden = origin != active
            if view.isHidden != hidden {
                #if os(macOS)
                if hidden, let responder = view.window?.firstResponder as? NSView,
                   responder.isDescendant(of: view) { view.window?.makeFirstResponder(nil) }
                #else
                if hidden { view.endEditing(true) }
                view.accessibilityElementsHidden = hidden
                #endif
                view.isHidden = hidden
            }
        }
    }
    #if os(macOS)
    func makeNSView(context: Context) -> NSView { NSView() }
    func updateNSView(_ view: NSView, context: Context) { update(view) }
    #else
    func makeUIView(context: Context) -> UIView { UIView() }
    func updateUIView(_ view: UIView, context: Context) { update(view) }
    #endif
}

private struct Unreachable: View {
    @ObservedObject var host: Host

    var body: some View {
        if let message = host.unreachable {
            Text(verbatim: message).font(.caption).foregroundStyle(.red).textSelection(.enabled)
                .accessibilityIdentifier("unreachable")
        }
    }
}

private struct HostDetails: View {
    @ObservedObject var host: Host
    let choose: (String) -> Void

    var body: some View {
        if let report = host.summary, let rows = report.sessions {
            Text(report.total == 1 ? "Connected, 1 session" : "Connected, \(report.total) sessions")
                .font(.subheadline).foregroundStyle(.secondary)
            ForEach(rows) { row in
                Button { choose(row.id) } label: {
                    HStack {
                        Image(systemName: row.id == report.selected ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(Color.accentColor)
                        Text(verbatim: row.label).lineLimit(1)
                        Spacer()
                        Text(verbatim: row.activity).font(.subheadline).foregroundStyle(.secondary)
                    }.padding(.vertical, 4).contentShape(Rectangle())
                }.buttonStyle(.plain).accessibilityIdentifier("session:\(row.label)")
                    .accessibilityValue(row.id == report.selected ? "Selected, \(row.activity)" : row.activity)
            }
            if rows.count < report.total { Text("Showing the first \(rows.count) sessions").font(.caption) }
        } else {
            Text(verbatim: host.status).font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct Launcher: View {
    @AppStorage("lastServer") private var address = "http://127.0.0.1:7731"
    @AppStorage("workspaceOrigins") private var saved = Data()
    @State private var bookmarks: [Bookmark] = []
    @State private var live: [String: Host] = [:]
    @State private var active: String?
    @State private var draft = ""
    @State private var linkDraft = ""
    @State private var name = ""
    @State private var problem: String?
    @State private var pairing: Task<Void, Never>?
    @State private var pairingNote: String?
    @State private var pairingCode: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let active, let entry = bookmarks.first(where: { $0.id == active }) {
                HStack {
                    Button("Hosts") { self.active = nil }
                    VStack(alignment: .leading) {
                        Text(verbatim: entry.name).lineLimit(1)
                        Text(verbatim: entry.origin).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        if let host = live[active] { Unreachable(host: host) }
                    }
                    Spacer()
                    Button("Disconnect") { disconnect(active) }
                }.padding(10)
                Divider()
            }
            ZStack(alignment: .topLeading) {
                Browsers(hosts: live, active: active).allowsHitTesting(active != nil)
                if active == nil { directory }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear {
            draft = address
            bookmarks = (try? JSONDecoder().decode([Bookmark].self, from: saved)) ?? []
        }
        .onDisappear { for host in live.values { host.close() }; live.removeAll(); active = nil; pairing?.cancel() }
        .onOpenURL { url in
            guard PairingLink(url.absoluteString) != nil else { return }
            // The link doesn't say where the server's web page is: the person
            // checks the server URL, then chooses Pair.
            linkDraft = url.absoluteString
            problem = nil
            self.active = nil
        }
    }

    private var directory: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("OpenRex").font(.title)
                Text("Connect to a server").font(.headline)
                Text("Use HTTPS for remote servers. For a local server, opt in with openrex server start --http-listen 127.0.0.1:7731. To pair instead of using an access token, paste a pairing link from a server running with --browser-pairing.").foregroundStyle(.secondary)
                TextField("Server URL", text: $draft).addressEntry()
                TextField("Pairing link (optional)", text: $linkDraft).addressEntry()
                TextField("Host name (optional)", text: $name)
                Button(linkDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Connect" : "Pair", action: connect)
                    .buttonStyle(.borderedProminent).disabled(pairing != nil)
                if let note = pairingNote {
                    Text(verbatim: note)
                    if let code = pairingCode {
                        Text(verbatim: code).font(.system(size: 34, weight: .semibold, design: .monospaced))
                            .accessibilityIdentifier("pairing-code")
                    }
                    Button("Cancel pairing") { pairing?.cancel(); endPairing(nil) }
                }
                if let problem { Text(verbatim: problem).foregroundStyle(.red) }
                if !bookmarks.isEmpty {
                    Text("Hosts").font(.headline).padding(.top, 8)
                    ForEach(bookmarks) { entry in
                        Divider()
                        HStack {
                            Button { open(entry) } label: { Text(verbatim: entry.name).lineLimit(1) }
                                .accessibilityIdentifier("host:\(entry.origin)")
                            Spacer()
                            Button("Remove", role: .destructive) {
                                disconnect(entry.id)
                                DeviceKeys.remove(entry.origin)
                                bookmarks.removeAll { $0.id == entry.id }
                                if address == entry.origin { address = "http://127.0.0.1:7731"; draft = address }
                                save()
                            }.accessibilityIdentifier("remove:\(entry.origin)")
                        }
                        Text(verbatim: entry.origin).font(.caption).foregroundStyle(.secondary)
                        if let host = live[entry.id] {
                            HostDetails(host: host) { session in active = entry.id; host.select(session) }
                        } else { Text("Disconnected").font(.caption).foregroundStyle(.secondary) }
                    }
                }
            }.padding().frame(maxWidth: 620, alignment: .leading)
        }.frame(maxWidth: .infinity, alignment: .leading)
        .textFieldStyle(.roundedBorder).onSubmit(connect)
    }

    private func save() { if let data = try? JSONEncoder().encode(bookmarks) { saved = data } }
    private func disconnect(_ id: String) {
        live.removeValue(forKey: id)?.close()
        if active == id { active = nil }
        problem = nil
    }
    private func open(_ entry: Bookmark) {
        guard let server = Server(entry.origin) else { return }
        if live[entry.id] == nil { live[entry.id] = Host(server, credential: DeviceKeys.key(for: entry.origin)) }
        active = entry.id
        problem = nil
    }

    // Keep a host in the list under the name the person gave, else the
    // server's own name or the name it already had.
    private func keep(_ server: Server, called title: String? = nil) -> Bookmark {
        let old = bookmarks.first(where: { $0.id == server.id })
        let alias = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let authority = server.url.host.map { host in host + (server.url.port.map { ":\($0)" } ?? "") }
        let given = alias.isEmpty ? title.flatMap { $0.isEmpty ? nil : $0 } : alias
        let entry = Bookmark(origin: server.id, name: given.map { String($0.prefix(128)) } ?? old?.name ?? authority ?? server.id)
        if let index = bookmarks.firstIndex(where: { $0.id == server.id }) { bookmarks[index] = entry }
        else { bookmarks.append(entry) }
        save()
        address = entry.origin
        name = ""
        return entry
    }
    private func connect() {
        if PairingLink(draft) != nil {
            linkDraft = draft.trimmingCharacters(in: .whitespacesAndNewlines)
            draft = address
            problem = "A pairing link doesn't name the server's web address. Check the server URL, then choose Pair."
            return
        }
        guard let server = Server(draft) else {
            problem = "Enter an HTTPS server origin or a loopback HTTP origin, without credentials, a path, or a query."
            return
        }
        let linkText = linkDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        if !linkText.isEmpty {
            guard let link = PairingLink(linkText) else {
                problem = "This is not a pairing link. Copy the rex://pair link the server shows."
                return
            }
            pair(server, link)
            return
        }
        open(keep(server))
    }

    private func endPairing(_ outcome: String?) {
        pairing = nil
        pairingNote = nil
        pairingCode = nil
        problem = outcome
    }

    // Ask the server to pair this device with the link's token. The device's
    // key never leaves this device except to that server.
    private func pair(_ server: Server, _ link: PairingLink) {
        guard let key = DeviceKeys.generate() else { problem = "Could not make a key for this device."; return }
        let shown = link.name.isEmpty ? server.id : link.name
        problem = nil
        pairingCode = nil
        pairingNote = "Asking \(shown) to pair…"
        pairing = Task { @MainActor in
            do {
                let title = try await Pairing.ask(server, token: link.token, key: key) { code, serverName in
                    pairingNote = "Check that \(serverName ?? shown) shows this code, then allow this device there:"
                    pairingCode = code.count == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code
                }
                guard !Task.isCancelled else { return }
                guard DeviceKeys.save(key, for: server.id) else {
                    endPairing("Paired, but the Keychain did not keep this device's key.")
                    return
                }
                linkDraft = ""
                draft = server.id
                let entry = keep(server, called: title ?? link.name)
                disconnect(entry.id)
                endPairing(nil)
                open(entry)
            } catch {
                if !Task.isCancelled { endPairing(error.localizedDescription) }
            }
        }
    }
}

private extension View {
    // A field for a URL or link: no capitals or corrections.
    func addressEntry() -> some View {
        #if os(iOS)
        keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
        self
        #endif
    }
}

@main
struct OpenRex: App {
    var body: some Scene { WindowGroup { Launcher() } }
}
