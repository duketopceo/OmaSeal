import Foundation
import OmaSealBarCore
import IOKit.pwr_mgt

// omaseal-presence --reason <text>
// Exit 0 = user authenticated, 1 = denied/cancelled/failed, 2 = unavailable.
// Prints nothing to stdout; at most one non-secret line to stderr.
//
// omaseal-presence --watch
// Streams OS lock events to stdout — one lowercase word per line, consumed
// by `omaseal agent watch`:
//   lock    — com.apple.screenIsLocked (DistributedNotificationCenter)
//   unlock  — com.apple.screenIsUnlocked
//   sleep   — IOKit system-will-sleep notification
// Runs until killed; writes are unbuffered FileHandle writes so the Go
// side sees each event as it happens.

func emit(_ event: String) {
    FileHandle.standardOutput.write(Data((event + "\n").utf8))
}

// The IOKit sleep callback needs the root port to acknowledge power
// changes — assigned right after registration, before any notification
// can arrive (sleep events only flow once the runloop source is added).
nonisolated(unsafe) var gPowerRootPort: io_connect_t = 0

// kIOMessage* macros aren't exported to Swift — iokit_common_msg(m) is
// sys_iokit (0x38<<26) | m; these are the resolved values from IOMessage.h.
// File scope because the IOKit callback is a C function pointer and
// cannot capture context.
let gMsgSystemWillSleep: UInt32 = 0xE0000280
let gMsgCanSystemSleep: UInt32 = 0xE0000270

func finish(_ outcome: PresenceOutcome) -> Never {
    if let m = outcome.message {
        FileHandle.standardError.write(Data(("omaseal-presence: " + m + "\n").utf8))
    }
    exit(outcome.exitCode)
}

let args = Array(CommandLine.arguments.dropFirst())
let mode = PresenceCheck.parseMode(args)

if mode == .watch {
    // Screen lock / unlock — DistributedNotificationCenter delivers to
    // plain CLI processes, no WindowServer connection needed.
    let dist = DistributedNotificationCenter.default()
    dist.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: nil) { _ in
        emit("lock")
    }
    dist.addObserver(forName: .init("com.apple.screenIsUnlocked"), object: nil, queue: nil) { _ in
        emit("unlock")
    }

    // Sleep — IOKit power notification. Acknowledging lets the kernel
    // proceed, but the Go-side session wipe is asynchronous once "sleep"
    // lands in the pipe: the ack is held until Go writes back on stdin
    // (bounded 4s). The wait block must run on the main RunLoop — the
    // callback fires on the IOKit thread and needs the loop turning,
    // which RunLoop.main.run() below provides.
    var powerPort: IONotificationPortRef?
    var powerNotifier: io_object_t = 0
    let rootPort = IORegisterForSystemPower(nil, &powerPort, { (_: UnsafeMutableRawPointer?, _: io_service_t, messageType: natural_t, messageArgument: UnsafeMutableRawPointer?) in
        if messageType == gMsgSystemWillSleep {
            emit("sleep")
            if gPowerRootPort != 0 {
                // Hold sleep until the Go watcher confirms the session
                // wipe with an "ack" line on our stdin (EOF counts — a
                // dead watcher must never stall suspend). Bounded 4s so
                // a stalled wipe still releases; macOS tolerates ~30s.
                let ackSem = DispatchSemaphore(value: 0)
                FileHandle.standardInput.readabilityHandler = { h in
                    _ = h.availableData
                    FileHandle.standardInput.readabilityHandler = nil
                    ackSem.signal()
                }
                DispatchQueue.main.async {
                    _ = ackSem.wait(timeout: .now() + 4)
                    FileHandle.standardInput.readabilityHandler = nil
                    IOAllowPowerChange(gPowerRootPort, Int(bitPattern: messageArgument))
                }
            }
        } else if messageType == gMsgCanSystemSleep && gPowerRootPort != 0 {
            IOAllowPowerChange(gPowerRootPort, Int(bitPattern: messageArgument))
        }
    }, &powerNotifier)
    if rootPort == 0 || powerPort == nil {
        finish(.unavailable("sleep watch: IORegisterForSystemPower failed"))
    }
    gPowerRootPort = rootPort
    if let src = IONotificationPortGetRunLoopSource(powerPort)?.takeUnretainedValue() {
        CFRunLoopAddSource(CFRunLoopGetMain(), src, .defaultMode)
    } else {
        finish(.unavailable("sleep watch: no runloop source"))
    }

    RunLoop.main.run()
    exit(0)
}

guard case .reason(let reason) = mode else {
    finish(.unavailable("usage: omaseal-presence --reason <text> | --watch"))
}

let semaphore = DispatchSemaphore(value: 0)
nonisolated(unsafe) var outcome: PresenceOutcome = .unavailable("no result")
Task {
    outcome = await PresenceCheck.run(reason: reason, evaluator: LocalPresenceEvaluator())
    semaphore.signal()
}
semaphore.wait()
finish(outcome)
