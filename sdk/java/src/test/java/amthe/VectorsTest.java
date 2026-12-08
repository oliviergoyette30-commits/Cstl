// SPDX-License-Identifier: Apache-2.0
package amthe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The conformance vectors: same bytes and verdicts as Python, TypeScript, Go and Rust. */
class VectorsTest {
    static final Path REPO = Path.of("..", "..");

    @SuppressWarnings("unchecked")
    static Map<String, Object> vectors() throws Exception {
        return (Map<String, Object>) Json.parse(Files.readString(REPO.resolve("conformance/vectors.json")));
    }

    @SuppressWarnings("unchecked")
    static Map<String, String> strings(Object o) {
        return (Map<String, String>) o;
    }

    @Test
    @SuppressWarnings("unchecked")
    void signingVectors() throws Exception {
        Map<String, Object> v = vectors();
        byte[] seed = HexFormat.of().parseHex((String) v.get("agent_private_key"));
        assertEquals(v.get("agent_public_key"), Signing.publicHexFromSeed(seed));
        for (Object o : (List<Object>) v.get("signing")) {
            Map<String, Object> s = (Map<String, Object>) o, msg = (Map<String, Object>) s.get("message");
            Message m = new Message();
            m.version = (String) msg.get("version");
            m.mode = (String) msg.get("mode");
            m.meta.putAll(strings(msg.get("meta")));
            m.intent.putAll(strings(msg.get("intent")));
            for (Object r : (List<Object>) msg.get("relations")) m.relations.add(strings(r));
            assertEquals(s.get("canonical"), new String(Signing.signingBytes(m), StandardCharsets.UTF_8), (String) s.get("name"));
            assertEquals(m.intent.get("signature"), Signing.signMessage(m, Signing.privateKeyFromSeed(seed)), (String) s.get("name"));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void tokenVectors() throws Exception {
        Map<String, Object> tv = (Map<String, Object>) vectors().get("token");
        Map<String, Object> f = (Map<String, Object>) tv.get("fields");
        Token base = new Token();
        base.agent = (String) f.get("agent");
        base.action = (String) f.get("action");
        base.requestId = (String) f.get("request_id");
        base.issuedAt = ((Double) f.get("issued_at")).longValue();
        base.expiresAt = ((Double) f.get("expires_at")).longValue();
        base.auditHash = (String) f.get("audit_hash");
        base.amount = (String) f.get("amount");
        base.signature = (String) tv.get("signature");
        assertEquals(tv.get("message"), new String(base.message(), StandardCharsets.UTF_8));
        for (Object o : (List<Object>) tv.get("verdicts")) {
            Map<String, Object> c = (Map<String, Object>) o;
            Token t = base.copy();
            if (c.get("token") != null) t.amount = (String) ((Map<String, Object>) c.get("token")).get("amount");
            Guard g = new Guard((String) tv.get("server_public_key"));
            double now = (Double) c.get("now");
            g.skew = (Double) tv.get("skew");
            g.clock = () -> now;
            g.requireProof = false;   // the vectors use plain tokens
            g.requireArgs = false;
            String got = "ok";
            try {
                g.check(t, (String) c.get("action"), new Guard.Call().agent((String) c.get("agent")).amount((String) c.get("amount")));
            } catch (Unauthorized e) {
                got = e.reason;
            }
            assertEquals(c.get("expect"), got, (String) c.get("case"));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void canonicalArgsVectors() throws Exception {
        List<Object> vs = (List<Object>) Json.parse(Files.readString(REPO.resolve("sdk/typescript/test/args_vectors.json")));
        for (Object o : vs) {
            Map<String, Object> v = (Map<String, Object>) o;
            assertEquals(v.get("canonical"), new String(Json.canonicalArgs(v.get("args")), StandardCharsets.UTF_8));
            assertEquals(v.get("sha256"), Json.argsSha256(v.get("args")));
        }
        assertEquals("{\"amount\":80,\"order_id\":42}", new String(Json.canonicalArgs(Map.of("order_id", 42, "amount", 80.0)), StandardCharsets.UTF_8));
        assertThrows(Json.ArgsException.class, () -> Json.canonicalArgs(Map.of("n", 1L << 54)));
        assertThrows(Json.ArgsException.class, () -> Json.canonicalArgs("\ud800"));
        assertThrows(Json.ArgsException.class, () -> Json.canonicalArgs(Double.NaN));
    }

    @Test
    void decimalsAndWire() {
        assertEquals("80.", Guard.decimal("80"));
        assertEquals("80.", Guard.decimal("8e1"));
        assertEquals("0.5", Guard.decimal(".5"));
        assertEquals("0.", Guard.decimal("-0"));
        assertEquals("9007199254740993.", Guard.decimal("9007199254740993"));
        for (String bad : new String[] {"", "abc", "1e999", "."}) assertNull(Guard.decimal(bad), bad);
        for (String bad : new String[] {"a\"b", "a\nb", " a", "x---END---"}) assertThrows(Wire.WireException.class, () -> Wire.value(bad));
        assertEquals("\"a,b\"", Wire.value("a,b"));
    }
}
