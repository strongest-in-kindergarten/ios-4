import Foundation
import LibXray
import RayCore

struct AppleXray: CoreInvoker {
    func invoke(_ requestJSON: String) throws -> String {
        var bytes = Array(requestJSON.utf8CString)
        guard let response = CGoInvoke(&bytes) else { throw CoreError.message("libXray returned no response") }
        defer { CGoFree(response) }
        return String(cString: response)
    }
}
