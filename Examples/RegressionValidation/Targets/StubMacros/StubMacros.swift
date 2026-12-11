// A macro target is an executable the compiler runs to expand macros. Nothing
// uses a macro from this one, so it is never run. It exists so that the package
// graph contains a host tool for the build to link.
@main
enum StubMacros {
    static func main() {}
}
