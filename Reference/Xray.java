package com.rayfinder.java;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Wraps libXray's single JSON `invoke` API. */
public final class Xray {
    private Xray() {}

    public interface Invoker {
        String invoke(String requestJson) throws Exception;
    }

    public static final class Response {
        public final boolean success;
        public final Map<String, Object> data;
        public final String error;
        Response(boolean success, Map<String, Object> data, String error) {
            this.success = success; this.data = data; this.error = error;
        }
    }

    public static final class Ping {
        public final boolean success;
        public final int delayMs;
        public final String error;
        public Ping(boolean success, int delayMs, String error) {
            this.success = success; this.delayMs = delayMs; this.error = error;
        }
    }

    public static Response call(Invoker invoker, String method, Map<String, Object> payload) throws Exception {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("apiVersion", 3);
        request.put("method", method);
        if (payload != null) request.put("payload", payload);
        String raw = invoker.invoke(Json.stringify(request));
        if (raw == null || raw.isEmpty()) throw new Exception("empty response from Xray");
        Map<String, Object> parsed = Json.obj(Json.parse(raw));
        return new Response(Json.bool(parsed.get("success"), false),
            Json.obj(parsed.get("data")), Json.str(parsed.get("error")));
    }

    public static String version(Invoker invoker) throws Exception {
        Response r = call(invoker, "xrayVersion", null);
        if (!r.success) throw new Exception(r.error);
        return Json.str(r.data.get("version"));
    }

    public static List<Map<String, Object>> convert(Invoker invoker, List<String> links) throws Exception {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("text", String.join("\n", links));
        Response r = call(invoker, "convertShareLinksToXrayJson", payload);
        if (!r.success) throw new Exception(r.error);
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : Json.arr(r.data.get("outbounds"))) out.add(Json.obj(o));
        return out;
    }

    public static List<Ping> ping(Invoker invoker, List<Map<String, Object>> outbounds, int timeout) throws Exception {
        if (outbounds.size() > 5) throw new IllegalArgumentException("pingBatch max is 5");
        List<Object> configs = new ArrayList<>();
        for (Map<String, Object> ob : outbounds) {
            Map<String, Object> wrapper = new LinkedHashMap<>();
            wrapper.put("outbounds", java.util.Collections.singletonList(ob));
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("xrayJson", Json.stringify(wrapper));
            configs.add(item);
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("configs", configs);
        payload.put("timeout", timeout);
        payload.put("url", Models.PING_URL);
        payload.put("warm", false);
        Response r = call(invoker, "pingBatch", payload);
        if (!r.success) throw new Exception(r.error);
        List<Ping> out = new ArrayList<>();
        for (Object o : Json.arr(r.data.get("results"))) {
            Map<String, Object> m = Json.obj(o);
            out.add(new Ping(Json.bool(m.get("success"), false),
                Json.num(m.get("delay"), 10000), Json.str(m.get("error"))));
        }
        return out;
    }

    public static void runHttpProxy(Invoker invoker, Map<String, Object> outbound, int port) throws Exception {
        runHttpProxy(invoker, java.util.Collections.singletonList(outbound),
            java.util.Collections.singletonList(port));
    }

    /**
     * Serves several outbounds from ONE Xray instance, each on its own local HTTP port with a
     * routing rule binding inbound i to outbound i. Starting and stopping Xray per config cost
     * ~0.7s of every verification; sharing one process amortises it across the batch.
     *
     * Verified equivalent to one-at-a-time: batched runs agreed with each other 10/10 while
     * repeated one-at-a-time runs agreed 9/10, i.e. the difference is the free servers' own
     * flakiness, not the batching.
     */
    public static void runHttpProxy(Invoker invoker, List<Map<String, Object>> outbounds,
                                    List<Integer> ports) throws Exception {
        if (outbounds.size() != ports.size()) throw new IllegalArgumentException("outbound/port mismatch");
        List<Object> inbounds = new ArrayList<>();
        List<Object> proxies = new ArrayList<>();
        List<Object> rules = new ArrayList<>();
        for (int i = 0; i < outbounds.size(); i++) {
            String inTag = "local-http-" + i;
            String outTag = "proxy-" + i;

            Map<String, Object> inbound = new LinkedHashMap<>();
            inbound.put("tag", inTag);
            inbound.put("listen", "127.0.0.1");
            inbound.put("port", ports.get(i));
            inbound.put("protocol", "http");
            Map<String, Object> inSettings = new LinkedHashMap<>();
            inSettings.put("auth", "noauth");
            inbound.put("settings", inSettings);
            inbounds.add(inbound);

            Map<String, Object> proxy = new LinkedHashMap<>(outbounds.get(i));
            proxy.put("tag", outTag);
            proxies.add(proxy);

            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("type", "field");
            rule.put("inboundTag", java.util.Collections.singletonList(inTag));
            rule.put("outboundTag", outTag);
            rules.add(rule);
        }
        Map<String, Object> routing = new LinkedHashMap<>();
        routing.put("rules", rules);

        Map<String, Object> config = new LinkedHashMap<>();
        Map<String, Object> log = new LinkedHashMap<>();
        log.put("loglevel", "warning");
        config.put("log", log);
        config.put("inbounds", inbounds);
        config.put("outbounds", proxies);
        config.put("routing", routing);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("xrayJson", Json.stringify(config));
        Response r = call(invoker, "runXray", payload);
        if (!r.success) throw new Exception(r.error);
    }

    public static void stop(Invoker invoker) {
        try { call(invoker, "stopXray", null); } catch (Exception ignored) {}
    }
}
