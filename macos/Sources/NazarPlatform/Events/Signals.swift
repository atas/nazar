import Darwin
import Dispatch

/// How a host of the Go core hears that it must stop.
public enum Signals {
    /// Runs handler on the main queue when one of signals arrives, in place
    /// of the signal's default action. The caller keeps the sources for as
    /// long as it listens.
    public static func onMain(_ signals: [Int32], _ handler: @escaping () -> Void) -> [DispatchSourceSignal] {
        signals.map { sig in
            signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            src.setEventHandler(handler: handler)
            src.resume()
            return src
        }
    }
}
