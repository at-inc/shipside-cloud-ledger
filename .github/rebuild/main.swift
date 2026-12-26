import Foundation
import ShipsideVerify

// Runs on a fresh Mac with the unmodified Shipside verifier and rebuild codec.
func run() throws {
    let args = CommandLine.arguments
    func read(_ path: String) throws -> [UInt8] {
        Array(try Data(contentsOf: URL(fileURLWithPath: path)))
    }
    let root = try read("root.json")
    guard Hex.encode(ShipsideCrypto.sha256(root)) == "fb5b0c6901be7364e96833f4b7899ad5eaf57379f92f313c1cd40c9f22ddff42"
        else { throw PolicyError("unexpected Cloud root") }
    let trust = try verifyTrust(trustedRoot: parseTrustedRoot(root).get(), trustedRootPayload: root, rootEnvelopes: [],
        targetsEnvelope: ShipsideJSON.parse(read("targets.json")).get(), state: ShipsideState(),
        now: UInt64(Date().timeIntervalSince1970)).get()
    guard Hex.encode(ShipsideCrypto.sha256(trust.targetsEnvelope.payload)) == "5598d068774d1ccf23072b0c2799633ba793585d595a2755129770cf6fab7275",
        let policy = try RebuildPolicy.from(targets: trust.targets, product: "cave").get(),
        policy.command == ["tools/build.sh"], policy.channels == ["production-cloud"], policy.env.isEmpty,
        policy.compare == .nitroPCRs(path: "enclave/out/pcrs.json")
        else { throw PolicyError("unexpected Cloud targets or policy") }
    print("Verified production-cloud targets 1, policy " + policy.digest)

    let bytes = try read("statement.json")
    let statement = try ReleaseStatement.parse(ShipsideJSON.parsePayload(bytes).get()).get()
    let rid = Hex.encode(Array(ShipsideCrypto.signingDigest(payloadType: PayloadType.release, payload: bytes)))
    guard rid == args[2] else { throw PolicyError("release ID mismatch") }
    guard statement.product == "cave", statement.channel == "production-cloud", statement.sequence == 1,
        statement.source.repository == "https://github.com/at-inc/cave", statement.predecessors.isEmpty,
        statement.source.previousCommit.isEmpty, statement.source.commit == args[1], statement.floor <= 1,
        trust.targets.builders.contains(where: { $0.id == statement.builder.id && $0.products.contains("cave") })
        else { throw PolicyError("expected initial CAVE production-cloud release from approved builder") }
    _ = try nitroMeasurements(statement).get()
    print("Verified statement ID and source commitment " + statement.source.commit)

    let dir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    let output = RebuildOutput(product: statement.product, channel: statement.channel, sequence: statement.sequence,
        version: statement.version, repository: statement.source.repository, commit: statement.source.commit,
        policyDigest: policy.digest, values: try Rebuild.collect(policy: policy, dir: dir))
    let checks = try RebuildOutput.parse(output.bytes).get().check(statement: statement, policy: policy)
    guard checks.count == 3, checks.allSatisfy({ $0.matches }) else { throw PolicyError("PCR mismatch") }
    try Data(output.bytes).write(to: dir.appendingPathComponent("rebuild-1.json"), options: .withoutOverwriting)
    print("Verified PCR0/1/2 for " + rid + " at " + statement.source.commit)
}
do { try run() } catch {
    FileHandle.standardError.write(Data("rebuild: \(error)\n".utf8))
    exit(1)
}
