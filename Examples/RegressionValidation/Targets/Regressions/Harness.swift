import Fuzzing

#if canImport(ObjectiveC)
import Synchronization

/// How many `Counted` objects exist.
private let liveObjects = Atomic<Int>(0)

private final class Counted {
    init() { liveObjects.add(1, ordering: .relaxed) }
    deinit { liveObjects.subtract(1, ordering: .relaxed) }
}
#endif

let fuzzTargets: @Sendable () -> Void = {
    // Nothing to run. The regression is that this package links at all.
    FuzzTarget("MacroInGraph") { _ in }

    #if canImport(ObjectiveC)
    // Each input leaves one object in the calling thread's autorelease pool, as
    // Foundation does whenever it returns an object through Objective-C. If a
    // pool is drained around every input, the previous input's object is gone
    // by the time the next one starts. If none is, they all stay until the
    // process runs out of memory.
    //
    // Counted rather than measured: libFuzzer checks its memory limit once a
    // second, so a short run that leaks everything still passes.
    FuzzTarget("Autorelease") { _ in
        precondition(
            liveObjects.load(ordering: .relaxed) == 0,
            "an autoreleased object outlived the input that created it")
        _ = Unmanaged.passRetained(Counted()).autorelease()
    }
    #endif
}
