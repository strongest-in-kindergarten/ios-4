import XCTest
@testable import RayCore
private final class FakeCore: CoreInvoker {
    var requests: [[String:Any]] = []
    var result: String = #"{"success":true,"data":{}}"#
    func invoke(_ requestJSON: String) throws -> String {
        requests.append(try XCTUnwrap(JSONSerialization.jsonObject(with: Data(requestJSON.utf8)) as? [String:Any]))
        return result
    }
}
final class CoreAPITests: XCTestCase {
    func testPingEnvelopeAndLimit() throws {
        let core = FakeCore(); core.result = #"{"success":true,"data":{"results":[{"success":true,"delay":42}]}}"#
        let result = try CoreAPI.ping(core, outbounds: [["protocol":"freedom"]])
        XCTAssertEqual(result.first?.delay, 42)
        let req = try XCTUnwrap(core.requests.first), payload = try XCTUnwrap(req["payload"] as? [String:Any])
        XCTAssertEqual(req["apiVersion"] as? Int, 3); XCTAssertEqual(payload["timeout"] as? Int, 4)
        let config = try XCTUnwrap((payload["configs"] as? [[String:Any]])?.first?["xrayJson"] as? String)
        XCTAssertNotNil(try JSONSerialization.jsonObject(with: Data(config.utf8)) as? [String:Any])
        XCTAssertThrowsError(try CoreAPI.ping(core, outbounds: Array(repeating: [:], count: 6)))
    }
    func testBatchRoutingAndPortSafety() throws {
        let config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom"],["protocol":"blackhole"]], ports: [18111,18112])
        let ins = try XCTUnwrap(config["inbounds"] as? [[String:Any]]), outs = try XCTUnwrap(config["outbounds"] as? [[String:Any]])
        let rules = try XCTUnwrap((config["routing"] as? [String:Any])?["rules"] as? [[String:Any]])
        XCTAssertEqual(ins.count, 2); XCTAssertEqual(outs.count, 2); XCTAssertEqual(rules.count, 2)
        for i in 0..<2 { XCTAssertEqual((rules[i]["inboundTag"] as? [String])?.first, ins[i]["tag"] as? String); XCTAssertEqual(rules[i]["outboundTag"] as? String, outs[i]["tag"] as? String) }
        XCTAssertThrowsError(try CoreAPI.proxyConfig(outbounds: [[:],[:]], ports: [1,1]))
    }
}
