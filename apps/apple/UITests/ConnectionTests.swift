import XCTest

final class ConnectionTests: XCTestCase {
    func testRejectsUnencryptedRemoteOrigin() {
        let app = XCUIApplication()
        app.launchArguments = ["-lastServer", "http://server.example:7731"]
        app.launch()
        app.buttons["Connect"].tap()
        let error = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "Enter an HTTPS server origin")).firstMatch
        XCTAssertTrue(error.waitForExistence(timeout: 5))
        XCTAssertFalse(app.webViews.firstMatch.exists)
    }

    // The host supplies a disposable daemon with a session named Simulator.
    func testConnectsToLiveTerminal() throws {
        let env = ProcessInfo.processInfo.environment
        guard let origin = env["OPENREX_TEST_URL"], let token = env["OPENREX_TEST_TOKEN"] else {
            throw XCTSkip("Provide TEST_RUNNER_OPENREX_TEST_URL and TEST_RUNNER_OPENREX_TEST_TOKEN")
        }
        let app = XCUIApplication()
        app.launchArguments = ["-lastServer", origin]
        app.launch()
        app.buttons["Connect"].tap()
        let web = app.webViews.firstMatch
        let field = web.secureTextFields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 12))
        field.tap()
        field.typeText(token)
        web.buttons["Connect"].tap()
        XCTAssertTrue(web.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", "Simulator")).firstMatch.waitForExistence(timeout: 12))
        web.buttons["New window"].firstMatch.tap()
        let label = web.textFields.firstMatch
        XCTAssertTrue(label.waitForExistence(timeout: 5))
        label.tap()
        let name = "Mobile " + UUID().uuidString.prefix(8)
        label.typeText(name)
        web.buttons["Create"].tap()
        XCTAssertTrue(web.buttons[name].firstMatch.waitForExistence(timeout: 8))
        app.buttons["Disconnect"].firstMatch.tap()
        XCTAssertTrue(app.textFields["Server URL"].waitForExistence(timeout: 5))
    }

    // The owner's side of pairing, over the west fixture's API.
    private func call(_ origin: String, _ token: String, _ path: String, _ body: [String: Any]? = nil) throws -> [String: Any] {
        var request = URLRequest(url: try XCTUnwrap(URL(string: origin + path)))
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let body {
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        var answer: [String: Any]?
        let done = expectation(description: path)
        URLSession.shared.dataTask(with: request) { data, response, _ in
            if (response as? HTTPURLResponse)?.statusCode == 200, let data {
                answer = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            }
            done.fulfill()
        }.resume()
        wait(for: [done], timeout: 10)
        return try XCTUnwrap(answer, "\(path) failed")
    }

    // Run with apps/apple/test-workspace.sh: west runs with --browser-pairing
    // and east without it.
    func testPairsWithLink() throws {
        let env = ProcessInfo.processInfo.environment
        guard let west = env["OPENREX_TEST_URL"], let token = env["OPENREX_TEST_TOKEN"],
              let east = env["OPENREX_EAST_URL"] else {
            throw XCTSkip("Requires the disposable daemons of test-workspace.sh")
        }
        continueAfterFailure = false
        func rpc(_ method: String, _ payload: [String: Any] = [:]) throws -> [String: Any] {
            try call(west, token, "/api/rpc", ["method": method, "payload": payload])
        }
        func request() throws -> [String: Any]? {
            (try call(west, token, "/api/server/status")["pairing"] as? [String: Any])?["request"] as? [String: Any]
        }
        let app = XCUIApplication()
        app.launchArguments = ["-lastServer", east]
        app.launch()
        let address = app.textFields["Server URL"]
        let linkField = app.textFields["Pairing link (optional)"]
        XCTAssertTrue(address.waitForExistence(timeout: 5))
        let link = try XCTUnwrap(try rpc("server.pairing.open")["link"] as? String)
        XCTAssertTrue(link.hasPrefix("rex://pair?a=rx"), link)

        // East wasn't started with --browser-pairing.
        linkField.tap()
        linkField.typeText(link)
        app.buttons["Pair"].tap()
        let refused = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", "This server doesn't let devices pair")).firstMatch
        XCTAssertTrue(refused.waitForExistence(timeout: 10))

        address.tap()
        address.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: east.count) + west)
        app.buttons["Pair"].tap()
        let shown = app.staticTexts["pairing-code"]
        XCTAssertTrue(shown.waitForExistence(timeout: 15))
        let code = shown.label.filter(\.isNumber)
        var asked: [String: Any]?
        for _ in 0..<50 where asked == nil {
            asked = try request()
            if asked == nil { Thread.sleep(forTimeInterval: 0.1) }
        }
        XCTAssertEqual(asked?["code"] as? String, code)
        let device = try XCTUnwrap(asked?["device_id"] as? String)
        _ = try rpc("server.pairing.confirm", ["device_id": device])

        // The device's key signs it in: no access token is asked for.
        let web = app.webViews.firstMatch
        XCTAssertTrue(web.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", "Simulator")).firstMatch.waitForExistence(timeout: 15))
        XCTAssertFalse(web.secureTextFields.firstMatch.exists)
        app.buttons["Hosts"].tap()
        app.buttons["remove:\(west)"].tap()
        _ = try rpc("server.pairing.remove", ["device_id": device])
    }

    // Run with apps/apple/test-workspace.sh and a simulator UDID.
    func testTwoHostWorkspace() throws {
        let env = ProcessInfo.processInfo.environment
        guard let west = env["OPENREX_TEST_URL"], let westToken = env["OPENREX_TEST_TOKEN"],
              let east = env["OPENREX_EAST_URL"], let eastToken = env["OPENREX_EAST_TOKEN"] else {
            throw XCTSkip("Requires two disposable loopback daemons")
        }
        continueAfterFailure = false
        for origin in [west, east] {
            let parts = try XCTUnwrap(URLComponents(string: origin))
            XCTAssertEqual(parts.scheme, "http")
            XCTAssertEqual(parts.host, "127.0.0.1")
            XCTAssertNotNil(parts.port)
        }
        let app = XCUIApplication()
        app.launchArguments = ["-lastServer", west]
        app.launch()
        func signIn(_ token: String) {
            let web = app.webViews.firstMatch
            let field = web.secureTextFields.firstMatch
            XCTAssertTrue(field.waitForExistence(timeout: 12))
            field.tap()
            field.typeText(token)
            web.buttons["Connect"].tap()
        }
        func directory() { app.buttons["Hosts"].tap() }
        func openHost(_ url: String) { app.buttons["host:\(url)"].tap() }
        func session(_ name: String) -> XCUIElement { app.buttons["session:\(name)"] }

        app.buttons["Connect"].tap()
        signIn(westToken)
        directory()
        XCTAssertTrue(session("West jobs").waitForExistence(timeout: 12))

        let address = app.textFields["Server URL"]
        address.tap()
        address.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: west.count) + east)
        let alias = app.textFields["Host name (optional)"]
        alias.tap()
        alias.typeText("East lab")
        app.buttons["Connect"].tap()
        // The second view must not inherit the first origin's login or summary.
        XCTAssertTrue(app.webViews.secureTextFields.firstMatch.waitForExistence(timeout: 12))
        directory()
        XCTAssertFalse(session("East jobs").exists)
        XCTAssertTrue(session("West jobs").exists)
        openHost(east)
        signIn(eastToken)
        directory()
        XCTAssertTrue(session("East jobs").waitForExistence(timeout: 12))
        XCTAssertTrue(session("West jobs").exists)
        XCTAssertTrue((session("East jobs").value as? String)?.contains("1 blocked") == true)
        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "Two connected hosts"
        shot.lifetime = .keepAlways
        add(shot)

        session("West jobs").tap()
        directory()
        XCTAssertEqual(session("West jobs").value as? String, "Selected, 1 live")
        XCTAssertTrue(session("East jobs").exists)
        // Both clients are hidden behind the directory. An external change
        // should arrive there without reopening or reauthenticating either.
        var request = URLRequest(url: try XCTUnwrap(URL(string: west + "/api/sessions")))
        request.httpMethod = "POST"
        request.setValue("Bearer \(westToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(#"{"label":"New build"}"#.utf8)
        let created = expectation(description: "Create a session in the west fixture")
        URLSession.shared.dataTask(with: request) { _, response, error in
            XCTAssertNil(error)
            XCTAssertTrue((200..<300).contains((response as? HTTPURLResponse)?.statusCode ?? 0))
            created.fulfill()
        }.resume()
        wait(for: [created], timeout: 5)
        XCTAssertTrue(session("New build").waitForExistence(timeout: 18))
        app.buttons["remove:\(west)"].tap()
        XCTAssertFalse(session("West jobs").exists)
        session("East jobs").tap()
        XCTAssertFalse(app.webViews.secureTextFields.firstMatch.exists)
        app.terminate()
        app.launch()
        XCTAssertTrue(app.buttons["host:\(east)"].waitForExistence(timeout: 8))
        XCTAssertEqual(app.buttons["host:\(east)"].label, "East lab")
        XCTAssertFalse(app.buttons["host:\(west)"].exists)
        XCTAssertFalse(app.webViews.firstMatch.exists)
        XCTAssertFalse(session("East jobs").exists)
        openHost(east)
        XCTAssertTrue(app.webViews.secureTextFields.firstMatch.waitForExistence(timeout: 12))
    }
}
