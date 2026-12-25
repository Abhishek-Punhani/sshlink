// Draws the app icon: two linked rings on green.
import Cocoa
let dir = CommandLine.arguments[1]
for (name, px) in [("16x16", 16), ("16x16@2x", 32), ("32x32", 32), ("32x32@2x", 64), ("128x128", 128), ("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512), ("512x512", 512), ("512x512@2x", 1024)] {
    let r = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: r)
    let s = CGFloat(px)
    NSColor(srgbRed: 0.06, green: 0.43, blue: 0.34, alpha: 1).setFill()
    NSBezierPath(roundedRect: NSRect(x: s * 0.08, y: s * 0.08, width: s * 0.84, height: s * 0.84), xRadius: s * 0.19, yRadius: s * 0.19).fill()
    for (x, white) in [(0.21, 1.0), (0.43, 0.78)] {
        NSColor(white: 1, alpha: white).setStroke()
        let p = NSBezierPath(ovalIn: NSRect(x: s * x, y: s * 0.32, width: s * 0.36, height: s * 0.36))
        p.lineWidth = s * 0.075
        p.stroke()
    }
    NSGraphicsContext.restoreGraphicsState()
    try! r.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(dir)/icon_\(name).png"))
}
