// swift-tools-version: 6.3
import CompilerPluginSupport
import PackageDescription

// Not an example. Two regressions that CI replays on macOS, which is where each
// was found. Neither involves a bug in code under test, so there is no library
// here, only a harness.
//
// `MacroInGraph`  A macro anywhere in the package graph is a host tool. Swift
//                 6.4's default build system gives it the flags the fuzz command
//                 passes to the build, so a linker flag that only makes sense
//                 for the fuzz executable stops the macro linking.
// `Autorelease`   An autoreleased object is freed when its pool is drained, and
//                 libFuzzer's loop never returns to anything that drains one.
let package = Package(
    name: "RegressionValidation",
    platforms: [.macOS(.v26)],
    dependencies: [.package(path: "../../")],
    targets: [
        .executableTarget(name: "Regressions", dependencies: ["RegressionsHarness"], path: "Targets/RegressionsShim"),
        .target(
            name: "RegressionsHarness",
            dependencies: [.product(name: "Fuzzing", package: "swift-fuzz"), "StubMacros"],
            path: "Targets/Regressions",
            plugins: [.plugin(name: "FuzzTargetPlugin", package: "swift-fuzz")]
        ),
        // Never expanded, so it needs no swift-syntax. Being linked is the test.
        .macro(name: "StubMacros", path: "Targets/StubMacros"),
    ]
)
