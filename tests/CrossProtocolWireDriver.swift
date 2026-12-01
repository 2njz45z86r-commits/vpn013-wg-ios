// Drives the production Swift failure/stop policy with an independent loopback peer harness.
import Foundation

@main enum CrossProtocolWireDriver {
    static func exchange(_ message: String) -> Bool {
        FileHandle.standardOutput.write(Data((message + "\n").utf8))
        return readLine() == "ok"
    }
    static func main() {
        var current = 0
        let coordinator = CrossProtocolCoordinator(count:2,enabled:true,start:{ index,_,done in
            current = index
            done(exchange("start \(index)") ? nil : NSError(domain:"loopback",code:1))
        },stop:{ done in
            done(exchange("stop \(current)") ? nil : NSError(domain:"loopback",code:2))
        },pause:{ _ in },ended:{ _ in preconditionFailure("unexpected terminal failure") })
        coordinator.start { error in precondition(error == nil) }
        precondition(exchange("payload 0"))
        coordinator.verifiedTraffic()
        precondition(exchange("interrupt 0"))
        precondition(coordinator.phase == .running(0))
        precondition(!exchange("payload 0") && !exchange("payload 0"))
        precondition(coordinator.failed() && coordinator.phase == .running(1))
        precondition(exchange("payload 1"))
        coordinator.verifiedTraffic()
        precondition(coordinator.trafficConfirmed)
        var stopped = false
        coordinator.stop { stopped = true }
        precondition(stopped && !coordinator.failed() && coordinator.phase == .stopped)
        precondition(exchange("finished"))
    }
}
