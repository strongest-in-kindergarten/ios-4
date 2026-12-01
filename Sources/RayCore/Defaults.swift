import Foundation

public enum Defaults {
    // Android measurements: source order is by observed live yield, not iOS performance.
    public static let sources: [String] = [
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
        "https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/all_configs.txt",
        "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY.txt",
        "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/main/configs/proxy_configs_deduplicated.txt",
        "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/iran_top100_checked.txt",
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/SoliSpirit-v2ray-configs-all_configs.txt",
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt",
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
        "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
        "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
        "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
        "https://raw.githubusercontent.com/imTheM0RI/vpn-sub/main/sub.txt",
        "https://raw.githubusercontent.com/wang1680/v2ray-configs/main/all_configs.txt",
    ]
    public static let sites: [Site] = [
        Site(key: "youtube", url: "https://www.youtube.com/", match: "youtube", label: "YT"),
        Site(key: "instagram", url: "https://www.instagram.com/", match: "instagram", label: "IG"),
        Site(key: "twitch", url: "https://www.twitch.tv/", match: "twitch", label: "Twitch"),
        Site(key: "aistudio", url: "https://aistudio.google.com/", match: "ai studio", label: "AIStudio"),
        Site(key: "github", url: "https://github.com/", match: "github", label: "GitHub")
    ]
    public static func sourceWeight(index: Int, url: String) -> Int {
        if [sources[6], sources[13], sources[14]].contains(url) { return 2 }
        if url == sources[7] { return 1 }
        return index < 3 ? 3 : index < 6 ? 2 : 1
    }
    public static func withMissingSources(_ saved: [String]) -> [String] {
        var result = saved
        for source in sources where !result.contains(source) { result.append(source) }
        return result
    }
}
