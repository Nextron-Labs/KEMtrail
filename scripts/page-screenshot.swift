// Render a web page to PNG with WebKit (macOS): swift page-screenshot.swift URL OUT.png WIDTH HEIGHT SCALE
// WIDTH and HEIGHT are in CSS pixels; on a Retina Mac the PNG has twice SCALE as many pixels.
// Used for the README screenshot of the HTML report; see docs/development.md.
import Cocoa
import WebKit

let args = CommandLine.arguments
let url = URL(string: args[1])!
let out = args[2]
let width = CGFloat(Double(args[3]) ?? 1280)
let height = CGFloat(Double(args[4]) ?? 1400)
let scale = CGFloat(Double(args[5]) ?? 2)

final class Delegate: NSObject, WKNavigationDelegate {
    func webView(_ w: WKWebView, didFinish _: WKNavigation!) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) {
            let c = WKSnapshotConfiguration()
            c.rect = CGRect(x: 0, y: 0, width: width, height: height)
            c.snapshotWidth = NSNumber(value: Double(width * scale))
            c.afterScreenUpdates = true
            w.takeSnapshot(with: c) { img, err in
                guard let img = img, let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
                      let png = rep.representation(using: .png, properties: [:])
                else {
                    print("snapshot failed: \(String(describing: err))")
                    exit(1)
                }
                try! png.write(to: URL(fileURLWithPath: out))
                print("wrote \(out) \(rep.pixelsWide)x\(rep.pixelsHigh)")
                exit(0)
            }
        }
    }

    func webView(_: WKWebView, didFail _: WKNavigation!, withError e: Error) { print(e); exit(1) }
    func webView(_: WKWebView, didFailProvisionalNavigation _: WKNavigation!, withError e: Error) { print(e); exit(1) }
}

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let window = NSWindow(contentRect: CGRect(x: -10000, y: -10000, width: width, height: height),
                      styleMask: [.borderless], backing: .buffered, defer: false)
let view = WKWebView(frame: CGRect(x: 0, y: 0, width: width, height: height))
window.contentView = view
view.setValue(false, forKey: "drawsBackground")
let delegate = Delegate()
view.navigationDelegate = delegate
view.load(URLRequest(url: url))
DispatchQueue.main.asyncAfter(deadline: .now() + 30) { print("timeout"); exit(2) }
app.run()
