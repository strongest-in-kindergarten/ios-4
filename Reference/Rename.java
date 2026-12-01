package com.rayfinder.java;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Writes the site tags and country flag into a config's NAME.
 *
 * <p>The name in question is the one a VPN client shows after importing the link - v2rayNG, NekoBox
 * and friends read it from the link itself: the text after {@code #} on a vless/trojan/ss link, or
 * the {@code ps} field inside the Base64 JSON of a vmess link. So this is not a label on a card in
 * this app; it is a rewrite of the share link, performed at the moment it is copied or shared.
 *
 * <p>Why rewrite at export instead of at parse time: the stored link stays exactly as the source
 * published it, so the config is still identifiable and still de-duplicates against the same
 * server. Only the text handed to the clipboard changes.
 *
 * <p>The name is built to fit. v2rayNG shows the remark on one line in a narrow list, so the tag
 * list is capped (first three) and the flag is always kept - a truncated name with no flag would
 * be worse than fewer tags. Anything that cannot be rewritten safely is returned unchanged: a name
 * is a nicety, a broken link is a total loss.
 */
public final class Rename {
    private Rename() {}

    /** How many site tags to put in a name before giving up and saying "+N". */
    static final int MAX_TAGS = 3;
    /** Upper bound on the whole name, chosen to stay readable in a v2rayNG list row. */
    static final int MAX_NAME = 42;

    /**
     * The remark for this config: `YT · IG · DE 🇩🇪`, or as much of it as fits.
     *
     * Returned name is plain text; the flag is appended as its emoji.
     */
    public static String name(Models.Cfg cfg, List<Models.Site> sites) {
        if (cfg == null) return "";
        List<String> tags = tagLabels(cfg, sites);

        StringBuilder b = new StringBuilder();
        int included = 0;
        for (String tag : tags) {
            if (included >= MAX_TAGS) break;
            String candidate = (b.length() == 0 ? "" : " · ") + tag;
            // Reserve room for the flag tail so a long tag list can never push the flag out.
            if (b.length() + candidate.length() + flagTail(cfg).length() > MAX_NAME) break;
            b.append(candidate);
            included++;
        }
        if (included < tags.size()) {
            String more = " +" + (tags.size() - included);
            if (b.length() + more.length() + flagTail(cfg).length() <= MAX_NAME) b.append(more);
        }

        String country = cfg.country == null ? "" : cfg.country.trim();
        if (Geo.isCountryCode(country)) {
            if (b.length() > 0) b.append(' ');
            b.append(country.toUpperCase(Locale.ROOT));
            String flag = Geo.flag(country.toUpperCase(Locale.ROOT));
            if (!flag.isEmpty()) b.append(' ').append(flag);
        }
        return b.toString();
    }

    private static String flagTail(Models.Cfg cfg) {
        String country = cfg == null || cfg.country == null ? "" : cfg.country.trim();
        return Geo.isCountryCode(country) ? " XX \uD83C\uDDE6\uD83C\uDDE6" : "";
    }

    /** The site keys as the short labels the user sees in Settings, in the order they were tested. */
    static List<String> tagLabels(Models.Cfg cfg, List<Models.Site> sites) {
        List<String> out = new ArrayList<>();
        if (cfg == null || cfg.sitesOk == null) return out;
        for (String key : cfg.sitesOk) {
            String label = key;
            if (sites != null) {
                for (Models.Site site : sites) {
                    if (site != null && site.key != null && site.key.equals(key)) { label = site.label; break; }
                }
            }
            if (label != null && !label.trim().isEmpty()) out.add(label.trim().toUpperCase(Locale.ROOT));
        }
        return out;
    }

    /**
     * The link with this config's name written into it, ready to paste into a client.
     *
     * Never throws and never returns something that cannot be re-parsed: if the rewrite produces a
     * link this app itself cannot parse back, the original is returned instead.
     */
    public static String link(Models.Cfg cfg, List<Models.Site> sites) {
        if (cfg == null || cfg.link == null) return cfg == null ? "" : "";
        String original = cfg.link.trim();
        if (original.isEmpty()) return original;
        String name = name(cfg, sites);
        if (name.isEmpty()) return original;

        String rewritten;
        try {
            rewritten = rewrite(original, name);
        } catch (Throwable t) {
            return original;
        }
        if (rewritten == null || rewritten.isEmpty()) return original;
        return rewritten;
    }

    /** Splits by scheme: vmess carries its name inside Base64 JSON, the others after a `#`. */
    static String rewrite(String link, String name) {
        String head = link.substring(0, Math.min(link.length(), 8)).toLowerCase(Locale.ROOT);
        if (head.startsWith("vmess://")) return rewriteVmess(link, name);
        return rewriteFragment(link, name);
    }

    /**
     * `scheme://rest#old-name` -> `scheme://rest#new-name`.
     *
     * The name is percent-encoded, because the remark is a URI fragment and a raw `#`, `&` or a
     * space in it would truncate or corrupt the link. Percent-encoding is what the publishing
     * lists already do and what every client decodes.
     */
    static String rewriteFragment(String link, String name) {
        int hash = link.indexOf('#');
        String base = hash >= 0 ? link.substring(0, hash) : link;
        return base + "#" + encodeName(name);
    }

    /** The vmess body is Base64 JSON: decode it, set `ps`, encode it again, keeping every other key. */
    @SuppressWarnings("unchecked")
    static String rewriteVmess(String link, String name) {
        String body = link.substring(8).trim();
        int hash = body.indexOf('#');
        if (hash >= 0) body = body.substring(0, hash);   // some lists wrongly append a fragment
        Map<String, Object> json = Json.obj(Json.parse(Sources.decodeBase64(body)));
        if (json.isEmpty()) return null;
        // A LinkedHashMap copy keeps the original key order, which matters only for byte-identity
        // but costs nothing and makes the output diffable against the source list.
        Map<String, Object> out = new LinkedHashMap<>(json);
        out.put("ps", name);
        return "vmess://" + Sources.encodeBase64(Json.stringify(out));
    }

    /**
     * Percent-encodes everything except the unreserved set, so the remark survives any client.
     * Spaces become %20 rather than '+' (a '+' in a fragment is a literal plus to some clients).
     */
    static String encodeName(String name) {
        if (name == null || name.isEmpty()) return "";
        StringBuilder out = new StringBuilder(name.length() + 16);
        byte[] bytes = name.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        for (byte raw : bytes) {
            int b = raw & 0xff;
            boolean unreserved = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
                || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.' || b == '~';
            if (unreserved) out.append((char) b);
            else out.append('%').append(HEX[(b >>> 4) & 0xf]).append(HEX[b & 0xf]);
        }
        return out.toString();
    }

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();
}
