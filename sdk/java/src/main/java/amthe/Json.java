// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Minimal JSON: a parser (objects become LinkedHashMap, arrays ArrayList,
 * numbers Double), and the canonical JSON of action arguments (spec 7.8):
 * keys sorted by UTF-16 units, no spaces, ECMAScript numbers, UTF-8.
 * Identical to amthe_guard.canonical_args (Python) and canonicalArgs (TypeScript).
 */
public final class Json {
    private Json() {}

    /** Arguments that have no canonical JSON form. */
    public static final class ArgsException extends IllegalArgumentException {
        public ArgsException(String m) { super(m); }
    }

    // --- parser ---
    public static Object parse(String text) {
        Json.Parser p = new Json.Parser(text);
        p.ws();
        Object v = p.value();
        p.ws();
        if (p.i != text.length()) throw new IllegalArgumentException("JSON : texte apres la valeur");
        return v;
    }

    private static final class Parser {
        final String s;
        int i;

        Parser(String s) { this.s = s; }

        void ws() { while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++; }

        IllegalArgumentException err() { return new IllegalArgumentException("JSON illisible a la position " + i); }

        Object value() {
            if (i >= s.length()) throw err();
            char c = s.charAt(i);
            switch (c) {
                case '{': {
                    i++;
                    Map<String, Object> m = new LinkedHashMap<>();
                    ws();
                    if (peek('}')) { i++; return m; }
                    while (true) {
                        ws();
                        String k = string();
                        ws();
                        expect(':');
                        ws();
                        m.put(k, value());
                        ws();
                        if (peek(',')) { i++; continue; }
                        expect('}');
                        return m;
                    }
                }
                case '[': {
                    i++;
                    List<Object> l = new ArrayList<>();
                    ws();
                    if (peek(']')) { i++; return l; }
                    while (true) {
                        ws();
                        l.add(value());
                        ws();
                        if (peek(',')) { i++; continue; }
                        expect(']');
                        return l;
                    }
                }
                case '"': return string();
                case 't': word("true"); return Boolean.TRUE;
                case 'f': word("false"); return Boolean.FALSE;
                case 'n': word("null"); return null;
                default: return number();
            }
        }

        boolean peek(char c) { return i < s.length() && s.charAt(i) == c; }

        void expect(char c) { if (!peek(c)) throw err(); i++; }

        void word(String w) { if (!s.startsWith(w, i)) throw err(); i += w.length(); }

        Double number() {
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (start == i) throw err();
            try {
                return Double.parseDouble(s.substring(start, i));
            } catch (NumberFormatException e) {
                throw err();
            }
        }

        String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (true) {
                if (i >= s.length()) throw err();
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = s.charAt(i++);
                switch (e) {
                    case 'n' -> b.append('\n');
                    case 't' -> b.append('\t');
                    case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'u' -> { b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; }
                    default -> b.append(e);
                }
            }
        }
    }

    // --- canonical form ---
    static String number(double d) {
        if (Double.isNaN(d) || Double.isInfinite(d)) throw new ArgsException("nombre non fini");
        if (d == 0) return "0";
        String sign = d < 0 ? "-" : "";
        // Double.toString gives the shortest digits that read back the same (JDK 19+).
        BigDecimal bd = new BigDecimal(Double.toString(Math.abs(d))).stripTrailingZeros();
        // Java writes at least two digits ("4.9E-324"); ECMAScript takes one when it reads back the same ("5e-324").
        if (bd.precision() == 2) {
            BigDecimal one = bd.round(new java.math.MathContext(1, java.math.RoundingMode.HALF_EVEN));
            if (Double.parseDouble(one.toString()) == Math.abs(d)) bd = one.stripTrailingZeros();
        }
        String digits = bd.unscaledValue().toString();
        int k = digits.length(), n = k - bd.scale();
        if (k <= n && n <= 21) return sign + digits + "0".repeat(n - k);
        if (0 < n && n <= 21) return sign + digits.substring(0, n) + "." + digits.substring(n);
        if (-6 < n && n <= 0) return sign + "0." + "0".repeat(-n) + digits;
        int e = n - 1;
        String mant = k == 1 ? digits : digits.charAt(0) + "." + digits.substring(1);
        return sign + mant + "e" + (e >= 0 ? "+" : "-") + Math.abs(e);
    }

    static String string(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) throw new ArgsException("demi-caractere UTF-16 isole");
                b.append(c).append(s.charAt(++i));
                continue;
            }
            if (Character.isLowSurrogate(c)) throw new ArgsException("demi-caractere UTF-16 isole");
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }

    private static final long MAX_SAFE = 1L << 53;

    private static void canon(StringBuilder b, Object v) {
        if (v == null) b.append("null");
        else if (v instanceof Boolean x) b.append(x);
        else if (v instanceof String x) b.append(string(x));
        else if (v instanceof Double || v instanceof Float) b.append(number(((Number) v).doubleValue()));
        else if (v instanceof Integer || v instanceof Long || v instanceof Short || v instanceof Byte) {
            long x = ((Number) v).longValue();
            if (Math.abs(x) > MAX_SAFE) throw new ArgsException("entier au-dela de 2^53");
            b.append(x);
        } else if (v instanceof List<?> l) {
            b.append('[');
            for (int i = 0; i < l.size(); i++) {
                if (i > 0) b.append(',');
                canon(b, l.get(i));
            }
            b.append(']');
        } else if (v instanceof Map<?, ?> m) {
            TreeMap<String, Object> sorted = new TreeMap<>(); // String.compareTo: UTF-16 units
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!(e.getKey() instanceof String k)) throw new ArgsException("cle d'objet non textuelle");
                sorted.put(k, e.getValue());
            }
            b.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) b.append(',');
                b.append(string(e.getKey())).append(':');
                canon(b, e.getValue());
                first = false;
            }
            b.append('}');
        } else throw new ArgsException("type non JSON : " + v.getClass().getName());
    }

    public static byte[] canonicalArgs(Object args) {
        StringBuilder b = new StringBuilder();
        canon(b, args);
        return b.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static String argsSha256(Object args) {
        return sha256Hex(canonicalArgs(args));
    }

    static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
