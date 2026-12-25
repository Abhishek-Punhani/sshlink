// The Mac window. It starts the sshlink program that lies next to it and shows
// that program's own page. All decisions are made there, none here.
import Cocoa
import WebKit

final class App: NSObject, NSApplicationDelegate, WKNavigationDelegate {
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 720),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
    let helper = Process()
    let toHelper = Pipe() // closes when we end, however we end; then the helper ends too
    var origin = ""

    func applicationDidFinishLaunching(_ n: Notification) {
        let settings = WKWebViewConfiguration()
        settings.websiteDataStore = .nonPersistent()
        let web = WKWebView(frame: .zero, configuration: settings)
        web.navigationDelegate = self
        window.title = "sshlink"
        window.contentView = web
        window.contentMinSize = NSSize(width: 380, height: 480)
        window.isReleasedWhenClosed = false
        window.center()

        let out = Pipe()
        helper.executableURL = Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("sshlink")
        helper.arguments = ["app", "--window"]
        helper.standardInput = toHelper
        helper.standardOutput = out
        helper.terminationHandler = { _ in DispatchQueue.main.async { NSApp.terminate(nil) } }
        do { try helper.run() } catch { return fail(error.localizedDescription) }
        DispatchQueue.global().async {
            var line = Data()
            while !line.contains(10) {
                let more = out.fileHandleForReading.availableData
                if more.isEmpty { break }
                line.append(more)
            }
            let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            DispatchQueue.main.async {
                guard let url = URL(string: text), url.host == "127.0.0.1", let port = url.port else {
                    return self.fail("The sshlink program did not start.")
                }
                self.origin = "http://127.0.0.1:\(port)/"
                web.load(URLRequest(url: url))
                self.window.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)
            }
        }
    }

    // The window shows our own page and never anything else.
    func webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        decisionHandler(a.request.url?.absoluteString.hasPrefix(origin) == true ? .allow : .cancel)
    }

    func fail(_ text: String) {
        let a = NSAlert()
        a.messageText = "sshlink could not start"
        a.informativeText = text
        a.runModal()
        NSApp.terminate(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ a: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ n: Notification) { helper.terminationHandler = nil; try? toHelper.fileHandleForWriting.close() }
}

let app = NSApplication.shared
let delegate = App()
app.delegate = delegate
app.setActivationPolicy(.regular)
let bar = NSMenu()
func menu(_ title: String, _ items: [(String, Selector, String)]) {
    let top = NSMenuItem(), m = NSMenu(title: title)
    for i in items { m.addItem(withTitle: i.0, action: i.1, keyEquivalent: i.2) }
    top.submenu = m
    bar.addItem(top)
}
menu("sshlink", [("Hide sshlink", #selector(NSApplication.hide(_:)), "h"), ("Quit sshlink", #selector(NSApplication.terminate(_:)), "q")])
menu("Edit", [("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a")])
menu("Window", [("Close", #selector(NSWindow.performClose(_:)), "w"), ("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m")])
app.mainMenu = bar
app.run()
