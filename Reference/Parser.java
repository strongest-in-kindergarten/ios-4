package com.rayfinder.java;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Turns public share links into complete Xray outbounds (same shape as the Python agent). */
public final class Parser {
    private static final List<String> SS_METHODS = Arrays.asList(
        "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
        "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"
    );

    private Parser() {}

    private static boolean bool(Object v) {
        if (v instanceof Boolean) return (Boolean) v;
        String t = Json.str(v);
        return t.equals("1") || t.equalsIgnoreCase("true") || t.equalsIgnoreCase("yes");
    }

    private static String net(Object raw) {
        String rawText = Json.str(raw);
        if (rawText.isEmpty()) return "tcp";
        String n = rawText.toLowerCase(Locale.ROOT);
        if (n.isEmpty()) return "tcp";
        if (n.equals("raw")) return "tcp";
        if (n.equals("splithttp")) return "xhttp";
        return n;
    }

    private static boolean supported(String n) {
        return n.equals("tcp") || n.equals("ws") || n.equals("grpc")
            || n.equals("xhttp") || n.equals("httpupgrade");
    }

    private static String s(Object v) { return Json.str(v); }

    /**
     * Builds real streamSettings. The earlier version only wrote network+security, so Xray had
     * no ws path, Host header, SNI, grpc serviceName or REALITY public key — almost every config
     * then failed its connect test, which is why the scan ended with 0 results.
     */
    private static Map<String, Object> streamSettings(Map<String, Object> p, Models.Settings settings) {
        String network = net(p.get("net"));
        if (!supported(network)) return null;
        if (network.equals("tcp") && s(p.get("htype")).equalsIgnoreCase("http")) return null;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("network", network);

        String sec = s(p.get("sec")).toLowerCase(Locale.ROOT);
        if (sec.isEmpty()) sec = "none";
        boolean insecure = bool(p.get("insecure"));
        if (sec.equals("tls")) {
            if (insecure && (settings == null || !settings.allowInsecure)) return null;
            Map<String, Object> tls = new LinkedHashMap<>();
            String sni = s(p.get("sni"));
            if (sni.isEmpty()) sni = s(p.get("host"));
            tls.put("serverName", sni);
            if (insecure) tls.put("allowInsecure", true);
            String alpn = s(p.get("alpn"));
            if (!alpn.isEmpty()) tls.put("alpn", Arrays.asList(alpn.split(",")));
            if (!s(p.get("fp")).isEmpty()) tls.put("fingerprint", s(p.get("fp")));
            out.put("security", "tls");
            out.put("tlsSettings", tls);
        } else if (sec.equals("reality")) {
            String pbk = s(p.get("pbk"));
            if (pbk.isEmpty()) return null;
            out.put("security", "reality");
            Map<String, Object> reality = new LinkedHashMap<>();
            reality.put("serverName", s(p.get("sni")));
            String fp = s(p.get("fp"));
            reality.put("fingerprint", fp.isEmpty() ? "chrome" : fp);
            reality.put("publicKey", pbk);
            reality.put("shortId", s(p.get("sid")));
            reality.put("spiderX", s(p.get("spx")));
            out.put("realitySettings", reality);
        } else if (!sec.equals("none")) {
            return null;
        }

        String path = s(p.get("path"));
        String host = s(p.get("host"));
        if (network.equals("ws")) {
            Map<String, Object> ws = new LinkedHashMap<>();
            ws.put("path", path.isEmpty() ? "/" : path);
            if (!host.isEmpty()) {
                Map<String, Object> headers = new LinkedHashMap<>();
                headers.put("Host", host);
                ws.put("headers", headers);
            }
            out.put("wsSettings", ws);
        } else if (network.equals("httpupgrade")) {
            Map<String, Object> hu = new LinkedHashMap<>();
            hu.put("path", path.isEmpty() ? "/" : path);
            if (!host.isEmpty()) hu.put("host", host);
            out.put("httpupgradeSettings", hu);
        } else if (network.equals("grpc")) {
            Map<String, Object> grpc = new LinkedHashMap<>();
            String service = s(p.get("svc"));
            grpc.put("serviceName", service.isEmpty() ? path : service);
            out.put("grpcSettings", grpc);
        } else if (network.equals("xhttp")) {
            Map<String, Object> xhttp = new LinkedHashMap<>();
            xhttp.put("path", path.isEmpty() ? "/" : path);
            if (!host.isEmpty()) xhttp.put("host", host);
            if (!s(p.get("mode")).isEmpty()) xhttp.put("mode", s(p.get("mode")));
            String extra = s(p.get("extra"));
            if (!extra.isEmpty()) {
                try { xhttp.put("extra", Json.parse(extra)); }
                catch (Exception e) { return null; }
            }
            out.put("xhttpSettings", xhttp);
        }
        return out;
    }

    public static Models.Cfg parse(String link) {
        return parse(link, new Models.Settings());
    }

    public static Models.Cfg parse(String link, Models.Settings settings) {
        if (link == null || link.length() > 3000) return null;
        // Only the scheme needs case folding; lowercasing a 3 KB link for every candidate
        // was one of the most expensive things in the parse stage.
        String lower = link.substring(0, Math.min(link.length(), 16)).toLowerCase(Locale.ROOT);
        try {
            Map<String, Object> ob;
            String host, protocol;
            int port;

            if (lower.startsWith("vmess://")) {
                Map<String, Object> d = Json.obj(Json.parse(Sources.decodeBase64(link.substring(8))));
                Map<String, Object> p = new LinkedHashMap<>();
                p.put("net", d.get("net"));
                p.put("sec", d.get("tls"));
                p.put("host", d.get("host"));
                p.put("path", d.get("path"));
                p.put("sni", d.get("sni"));
                p.put("alpn", d.get("alpn"));
                p.put("fp", d.get("fp"));
                p.put("htype", d.get("type"));
                p.put("insecure", bool(d.get("allowInsecure")) ? "1" : "");
                Map<String, Object> stream = streamSettings(p, settings);
                if (stream == null) return null;

                host = s(d.get("add")).trim();
                port = Json.num(d.get("port"), 0);
                Map<String, Object> user = new LinkedHashMap<>();
                user.put("id", s(d.get("id")));
                String cipher = s(d.get("scy"));
                user.put("security", cipher.isEmpty() ? "auto" : cipher);
                user.put("alterId", Json.num(d.get("aid"), 0));
                Map<String, Object> vnext = new LinkedHashMap<>();
                vnext.put("address", host); vnext.put("port", port);
                vnext.put("users", Arrays.asList(user));
                Map<String, Object> settingsMap = new LinkedHashMap<>();
                settingsMap.put("vnext", Arrays.asList(vnext));
                ob = new LinkedHashMap<>();
                ob.put("protocol", "vmess"); ob.put("settings", settingsMap); ob.put("streamSettings", stream);
                protocol = "vmess";
            } else if (lower.startsWith("vless://") || lower.startsWith("trojan://")) {
                return parseUrlStyle(link, lower.startsWith("vless://") ? "vless" : "trojan", settings);
            } else if (lower.startsWith("ss://")) {
                // Some lists mislabel REALITY/TLS VLESS links as ss:// — the Python agent
                // handles them as VLESS too.
                String head = link.substring(0, Math.min(link.length(), 600)).toLowerCase(Locale.ROOT);
                if (head.contains("pbk=") || head.contains("security=reality") || head.contains("security=tls")) {
                    return parseUrlStyle("vless://" + link.substring(5), "vless", settings);
                }
                if (link.substring(0, Math.min(link.length(), 600)).toLowerCase(Locale.ROOT)
                        .contains("plugin=")) return null;
                String body = link.substring(5).split("#")[0].split("\\?")[0];
                String userinfo, hostport;
                if (body.contains("@")) {
                    int at = body.lastIndexOf('@');
                    userinfo = body.substring(0, at);
                    hostport = body.substring(at + 1);
                } else {
                    String decoded = Sources.decodeBase64(body);
                    int at = decoded.lastIndexOf('@');
                    if (at < 0) return null;
                    userinfo = decoded.substring(0, at);
                    hostport = decoded.substring(at + 1);
                }
                if (!userinfo.contains(":")) {
                    try {
                        String decoded = Sources.decodeBase64(userinfo);
                        if (decoded.contains(":")) userinfo = decoded;
                        else userinfo = decode(userinfo);
                    } catch (Exception ignored) {
                        userinfo = decode(userinfo);
                    }
                }
                int colon = userinfo.indexOf(':');
                if (colon < 0) return null;
                String method = userinfo.substring(0, colon).toLowerCase(Locale.ROOT);
                String password = userinfo.substring(colon + 1);
                if (!SS_METHODS.contains(method)) return null;
                int hp = hostport.lastIndexOf(':');
                if (hp < 0) return null;
                host = hostport.substring(0, hp).replace("[", "").replace("]", "");
                port = Json.num(hostport.substring(hp + 1), 0);
                Map<String, Object> server = new LinkedHashMap<>();
                server.put("address", host); server.put("port", port);
                server.put("method", method); server.put("password", password);
                Map<String, Object> settingsMap = new LinkedHashMap<>();
                settingsMap.put("servers", Arrays.asList(server));
                ob = new LinkedHashMap<>();
                ob.put("protocol", "shadowsocks"); ob.put("settings", settingsMap);
                ob.put("streamSettings", streamSettings(java.util.Collections.singletonMap("net", "tcp"), settings));
                protocol = "ss";
            } else return null;

            if (host == null || host.isEmpty() || port < 1 || port > 65535) return null;
            Models.Cfg c = new Models.Cfg();
            c.link = link; c.source = ""; c.protocol = protocol;
            c.host = host; c.port = port; c.outbound = ob;
            c.traits = Safety.traits(ob);
            c.id = Safety.endpointKey(ob);
            c.addedAt = System.currentTimeMillis();
            return c;
        } catch (Exception e) {
            return null;
        }
    }

    private static Models.Cfg parseUrlStyle(String link, String protocol, Models.Settings settings) {
        Url u = splitUrl(link);
        if (u == null || u.host.isEmpty()) return null;
        // A present-but-invalid port (":", ":0", ":99999", ":abc") used to be quietly turned into
        // 443, which produced a config pointing at a port the server does not listen on. Such
        // configs can never work, so they are rejected instead.
        String rawAuthority = authorityOf(link);
        if (rawAuthority != null && rawAuthority.lastIndexOf(':') > 0) {
            String afterColon = rawAuthority.substring(rawAuthority.lastIndexOf(':') + 1);
            if (!afterColon.isEmpty() && u.port <= 0) return null;
        }
        int port = u.port > 0 ? u.port : 443;
        if (!validHost(u.host)) return null;
        Map<String, Object> q = query(u.rawQuery);
        boolean insecure = bool(q.get("allowinsecure")) || bool(q.get("insecure"));

        Map<String, Object> p = new LinkedHashMap<>();
        p.put("net", q.get("type"));
        p.put("sec", q.get("security"));
        p.put("host", q.get("host"));
        p.put("path", q.get("path"));
        p.put("sni", q.get("sni"));
        p.put("alpn", q.get("alpn"));
        p.put("fp", q.get("fp"));
        p.put("pbk", q.get("pbk"));
        p.put("sid", q.get("sid"));
        p.put("spx", q.get("spx"));
        p.put("svc", q.get("servicename"));
        p.put("htype", q.get("headertype"));
        p.put("mode", q.get("mode"));
        p.put("extra", q.get("extra"));
        p.put("insecure", insecure ? "1" : "");
        Map<String, Object> stream = streamSettings(p, settings);
        if (stream == null) return null;

        String userInfo = u.userInfo == null ? "" : u.userInfo;
        int firstColon = userInfo.indexOf(':');
        String user = decode(firstColon >= 0 ? userInfo.substring(0, firstColon) : userInfo);
        if (user.isEmpty()) return null;

        Map<String, Object> settingsMap = new LinkedHashMap<>();
        Map<String, Object> ob = new LinkedHashMap<>();
        if ("vless".equals(protocol)) {
            Map<String, Object> userObj = new LinkedHashMap<>();
            userObj.put("id", user);
            String encryption = s(q.get("encryption"));
            userObj.put("encryption", encryption.isEmpty() ? "none" : encryption);
            String flow = s(q.get("flow"));
            String network = s(stream.get("network"));
            String sec = s(stream.get("security"));
            if (!flow.isEmpty() && network.equals("tcp") && (sec.equals("tls") || sec.equals("reality"))) {
                userObj.put("flow", flow);
            }
            Map<String, Object> vnext = new LinkedHashMap<>();
            vnext.put("address", u.host); vnext.put("port", port);
            vnext.put("users", Arrays.asList(userObj));
            settingsMap.put("vnext", Arrays.asList(vnext));
            ob.put("protocol", "vless");
        } else {
            Map<String, Object> server = new LinkedHashMap<>();
            server.put("address", u.host); server.put("port", port); server.put("password", user);
            settingsMap.put("servers", Arrays.asList(server));
            ob.put("protocol", "trojan");
        }
        ob.put("settings", settingsMap);
        ob.put("streamSettings", stream);

        Models.Cfg c = new Models.Cfg();
        c.link = link; c.source = ""; c.protocol = protocol;
        c.host = u.host; c.port = port; c.outbound = ob;
        c.traits = Safety.traits(ob);
        c.id = Safety.endpointKey(ob);
        c.addedAt = System.currentTimeMillis();
        return c;
    }

    /** Lenient URL split — java.net.URI rejects spaces/brackets common in real config lists. */
    private static final class Url {
        String userInfo, host, rawQuery;
        int port = -1;
    }

    /** The "host:port" part of a link, used to tell "no port" apart from "bad port". */
    private static String authorityOf(String link) {
        int end = link.indexOf("://");
        if (end < 0) return null;
        String rest = link.substring(end + 3);
        int stop = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '?' || c == '#' || c == '/') { stop = i; break; }
        }
        rest = rest.substring(0, stop);
        int at = rest.lastIndexOf('@');
        return at >= 0 ? rest.substring(at + 1) : rest;
    }

    /**
     * A host must be something the phone can actually dial. A space, a stray quote or a lone
     * dot is not; such configs only waste probe slots and DNS lookups.
     */
    private static boolean validHost(String host) {
        if (host == null || host.isEmpty() || host.length() > 253) return false;
        if (host.equals(".") || host.startsWith(".") || host.endsWith(".")) return false;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (c <= 0x20 || c >= 0x7f) return false;
            if ("\"'`<>\\^|{}[]()".indexOf(c) >= 0) return false;
        }
        return true;
    }

    private static Url splitUrl(String link) {
        int schemeEnd = link.indexOf("://");
        if (schemeEnd <= 0) return null;
        String rest = link.substring(schemeEnd + 3);
        Url u = new Url();
        int hash = rest.indexOf('#');
        if (hash >= 0) rest = rest.substring(0, hash);
        int q = rest.indexOf('?');
        if (q >= 0) { u.rawQuery = rest.substring(q + 1); rest = rest.substring(0, q); }
        int slash = rest.indexOf('/');
        if (slash >= 0) rest = rest.substring(0, slash);
        int at = rest.lastIndexOf('@');
        String hostport = rest;
        if (at >= 0) { u.userInfo = rest.substring(0, at); hostport = rest.substring(at + 1); }
        if (hostport.startsWith("[")) {
            int close = hostport.indexOf(']');
            if (close < 0) return null;
            u.host = hostport.substring(1, close);
            String tail = hostport.substring(close + 1);
            if (tail.startsWith(":")) u.port = port(tail.substring(1));
        } else {
            int colon = hostport.lastIndexOf(':');
            if (colon >= 0) {
                u.host = hostport.substring(0, colon);
                u.port = port(hostport.substring(colon + 1));
            } else u.host = hostport;
        }
        return u;
    }

    private static int port(String raw) {
        try {
            int p = Integer.parseInt(raw.trim());
            return p > 0 && p <= 65535 ? p : -1;
        } catch (Exception e) { return -1; }
    }

    private static Map<String, Object> query(String raw) {
        Map<String, Object> q = new LinkedHashMap<>();
        if (raw == null) return q;
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) continue;
            String[] kv = pair.split("=", 2);
            q.put(decode(kv[0]).toLowerCase(Locale.ROOT), decode(kv.length > 1 ? kv[1] : ""));
        }
        return q;
    }

    private static String decode(String v) {
        try { return URLDecoder.decode(v, StandardCharsets.UTF_8.name()); }
        catch (Exception e) { return v; }
    }
}
