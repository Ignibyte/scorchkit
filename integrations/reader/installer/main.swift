import Foundation

let usage = """
Install verify|prepare|install|rollback|uninstall --trust PUBLIC_KEY
Install install --trust PUBLIC_KEY [--adopt SHA256] [--require-reader]
Use the independent publisher key after verifying the installer digest.
"""

func run() throws {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["--help"] { print(usage); return }
    let actions = ["verify","prepare","install","rollback","uninstall"]
    guard args.count >= 3, actions.contains(args[0]), args[1] == "--trust",
          let file = Bundle.main.executableURL else { throw ReviewProblem.message(usage) }
    var options = Array(args.dropFirst(3))
    let credential = options.last == "--require-reader"
    if credential { options.removeLast() }
    let adopt = options.count == 2 && options[0] == "--adopt" && isDigest(options[1]) ? options[1] : nil
    try require((args[0] == "install" || args.count == 3) && (options.isEmpty || adopt != nil), usage)
    let root = URL(fileURLWithPath: try canonical(file.path)).deletingLastPathComponent()
    let bundle = try Package(folder: root, key: args[2])
    if args[0] == "verify" {
        print("Signature and \(bundle.manifest.files.count) files verified. ScorchKit \(bundle.version) / OMP 19.8.4")
        return
    }
    let manager = try Manager(bundle)
    try require(manager.registry.removing == nil || args[0] == "uninstall",
                "Removal was interrupted. Repeat uninstall to finish restoring the previous commands.")
    switch args[0] {
    case "prepare": print(try manager.prepare().folder.path)
    case "install":
        let staged = try manager.prepare()
        try manager.activate(staged, adopt: adopt, needCredential: credential)
        print("Installed \(staged.version). Open a new terminal and type omp sample.")
    case "rollback": try manager.rollback()
    case "uninstall": try manager.uninstall()
    default: throw ReviewProblem.message(usage)
    }
}

umask(0o077)
do { try run() }
catch ReviewProblem.message(let message) {
    FileHandle.standardError.write(Data(("Install: " + message + "\n").utf8))
    exit(1)
}
catch {
    FileHandle.standardError.write(Data("Install: Check the signature, private files, disk space and command conflicts.\n".utf8))
    exit(1)
}
