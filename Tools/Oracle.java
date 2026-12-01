package com.rayfinder.java;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
/** Generates expected results using only the supplied new Android implementation. */
public class Oracle {
    public static void main(String[] args) throws Exception {
        String text = Files.readString(Path.of("test/fixtures/iran.txt"), StandardCharsets.UTF_8);
        String block = Files.readString(Path.of("test/fixtures/blocklist.txt"), StandardCharsets.UTF_8);
        Models.Settings settings = new Models.Settings();
        long[] ranges = Safety.loadBlocklist(block);
        List<Object> rows = new ArrayList<>();
        for (String link : Sources.extract(text)) {
            Models.Cfg config = Parser.parse(link, settings);
            Map<String,Object> row = new LinkedHashMap<>();
            row.put("link", link);
            if (config != null) {
                row.put("host",config.host); row.put("port",config.port); row.put("protocol",config.protocol);
                row.put("id",config.id); row.put("safe",Safety.passes(config, settings, ranges));
            }
            rows.add(row);
        }
        Files.writeString(Path.of("Tests/RayCoreTests/Fixtures/android-oracle.json"), Json.stringify(rows), StandardCharsets.UTF_8);
        System.out.println("Oracle generated: " + rows.size() + " links");
    }
}
