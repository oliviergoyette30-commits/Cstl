// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** AMTHE text format (spec sections 2 and 3). */
public final class Wire {
    private Wire() {}

    /** A key or a value the AMTHE wire cannot carry exactly. */
    public static final class WireException extends IllegalArgumentException {
        public WireException(String m) { super(m); }
    }

    /** One parsed line of a response. */
    public record Block(String name, Map<String, String> fields) {}

    private static final Pattern BAD_KEY = Pattern.compile("[\\s=,\\[\\]\"]");

    static String key(String k) {
        if (k == null || k.isEmpty() || BAD_KEY.matcher(k).find()) throw new WireException("cle invalide : " + k);
        return k;
    }

    /** Section 3.2: a forbidden value is refused, never altered. */
    public static String value(String v) {
        if (v == null) throw new WireException("valeur absente");
        if (v.contains("\"")) throw new WireException("guillemet non transportable : " + v);
        if (v.contains("\n") || v.contains("\r")) throw new WireException("retour a la ligne non transportable");
        if (!v.strip().equals(v)) throw new WireException("espaces en bord de valeur : '" + v + "'");
        if (v.contains("---END---")) throw new WireException("la valeur contient ---END---");
        return (v.contains(",") || v.contains("[") || v.contains("]")) ? "\"" + v + "\"" : v;
    }

    private static void block(StringBuilder b, String name, Map<String, String> f) {
        b.append(name).append(" [");
        boolean first = true;
        for (Map.Entry<String, String> e : f.entrySet()) {
            if (!first) b.append(", ");
            b.append(key(e.getKey())).append('=').append(value(e.getValue()));
            first = false;
        }
        b.append("]\n");
    }

    public static String render(Message m) {
        StringBuilder b = new StringBuilder("#!AMTHE ").append(m.version).append(" MODE=").append(m.mode).append('\n');
        block(b, "META", m.meta);
        block(b, "INTENT_PAYLOAD", m.intent);
        for (Map<String, String> r : m.relations) block(b, "RELATION", r);
        return b.append("---END---\n").toString();
    }

    /** Section 3.3: commas outside quotes, first "=", spaces and quotes trimmed. */
    public static Map<String, String> splitFields(String content) {
        List<String> parts = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < content.length(); i++) {
            char ch = content.charAt(i);
            if (ch == '"') quoted = !quoted;
            if (ch == ',' && !quoted) {
                parts.add(cur.toString());
                cur.setLength(0);
            } else cur.append(ch);
        }
        parts.add(cur.toString());
        Map<String, String> out = new LinkedHashMap<>();
        for (String p : parts) {
            int i = p.indexOf('=');
            if (i < 0) continue;
            out.put(p.substring(0, i).strip(), p.substring(i + 1).strip().replaceAll("^\"+|\"+$", ""));
        }
        return out;
    }

    public static List<Block> parse(String text) {
        List<Block> blocks = new ArrayList<>();
        String[] lines = text.split("\n", -1);
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i].strip();
            if (line.equals("---END---")) break;
            int j = line.indexOf(" [");
            if (j > 0 && line.endsWith("]")) blocks.add(new Block(line.substring(0, j), splitFields(line.substring(j + 2, line.length() - 1))));
        }
        return blocks;
    }

    public static Map<String, String> first(List<Block> blocks, String name) {
        for (Block b : blocks) if (b.name().equals(name)) return b.fields();
        return new LinkedHashMap<>();
    }
}
