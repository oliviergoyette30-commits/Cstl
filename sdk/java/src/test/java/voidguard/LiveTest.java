package voidguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** Against the REAL VOIDGUARD server (target/debug/voidguard_parser); skipped if it is not built. */
class LiveTest {
    static final Path BINARY = Path.of("..", "..", "target", "debug", "voidguard_parser").toAbsolutePath().normalize();

    static int freePort() throws Exception {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    static Process start(Path dir, int port, String... extra) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(BINARY.toString()).directory(dir.toFile()).redirectErrorStream(true)
            .redirectOutput(dir.resolve("server.log").toFile());
        Map<String, String> env = pb.environment();
        env.keySet().removeIf(k -> k.startsWith("VOIDGUARD_"));
        env.put("VOIDGUARD_PORT", String.valueOf(port));
        env.put("VOIDGUARD_REST_PORT", String.valueOf(freePort()));
        env.put("VOIDGUARD_KB_VERIFY", "off");
        env.put("VOIDGUARD_POLICY_AUTHORS", "owner_*");
        env.put("VOIDGUARD_ACTION_DEFAULT", "deny");
        for (String kv : extra) env.put(kv.substring(0, kv.indexOf('=')), kv.substring(kv.indexOf('=') + 1));
        Process p = pb.start();
        for (int i = 0; i < 240; i++) {
            try (Socket s = new Socket("127.0.0.1", port)) {
                if (Files.exists(dir.resolve("voidguard_adn.db.server_key.pub"))) return p;
            } catch (Exception e) {
                // not yet
            }
            Thread.sleep(250);
        }
        p.destroy();
        throw new IllegalStateException("serveur non demarre");
    }

    static Agent agent(Path dir, String name, int port) throws Exception {
        Agent a = new Agent(name, dir.resolve("keys").resolve("agent_" + name + ".key"));
        a.port = port;
        return a;
    }

    static String reason(Exception e) {
        if (e instanceof ActionDenied d) return d.reason;
        if (e instanceof Unauthorized u) return u.reason;
        return e.toString();
    }

    @Test
    void authorizeThenGuard() throws Exception {
        assumeTrue(Files.exists(BINARY), "cargo build --bin voidguard_parser requis");
        Path dir = Files.createTempDirectory("voidguard_java_");
        int port = freePort();
        Process server = start(dir, port);
        try {
            String pub = Files.readString(dir.resolve("voidguard_adn.db.server_key.pub")).strip();
            Agent owner = agent(dir, "owner_ops", port), bot = agent(dir, "bot_java", port);
            assertTrue(owner.register());
            assertTrue(bot.register());
            Response r = owner.sendRelations(List.of(
                Map.of("type", "PERFORM", "subject", "bot_java", "object", "refund_order", "modality", "MAY", "amount_at_most", "100"),
                Map.of("type", "PERFORM", "subject", "bot_java", "object", "read_logs", "modality", "MAY"),
                Map.of("type", "PERFORM", "subject", "bot_java", "object", "wipe_db", "modality", "MUST_NOT", "reason", "production")));
            assertFalse("error".equals(r.meta.get("status")), r.raw);
            Guard g = new Guard(pub);
            AtomicInteger ran = new AtomicInteger();

            Token tok = bot.authorize("read_logs");
            g.run(tok, "read_logs", ran::incrementAndGet, new Guard.Call().agent("bot_java"));
            assertEquals("already_used", reason(assertThrows(Unauthorized.class, () -> g.run(tok, "read_logs", ran::incrementAndGet, null))));

            assertEquals("forbidden", reason(assertThrows(ActionDenied.class, () -> bot.authorize("wipe_db"))));
            assertEquals("default_deny_no_explicit_permission", reason(assertThrows(ActionDenied.class, () -> bot.authorize("drop_table"))));
            assertThrows(ActionDenied.class, () -> bot.authorize("refund_order", new Agent.Options().amount("500")));

            Map<String, Object> args = Map.of("order_id", 42, "amount", 80);
            Token t80 = bot.authorize("refund_order", new Agent.Options().amount("80").args(args));
            assertEquals("wrong_amount", reason(assertThrows(Unauthorized.class,
                () -> g.check(t80, "refund_order", new Guard.Call().amount("8000").args(args)))));
            assertEquals("wrong_args", reason(assertThrows(Unauthorized.class,
                () -> g.check(t80, "refund_order", new Guard.Call().amount("80").args(Map.of("order_id", 43, "amount", 80))))));
            Token forged = t80.copy();
            forged.amount = "8000";
            assertEquals("bad_signature", reason(assertThrows(Unauthorized.class,
                () -> g.check(forged, "refund_order", new Guard.Call().amount("8000").args(args)))));
            g.run(t80, "refund_order", ran::incrementAndGet, new Guard.Call().amount("80.0").args(args));

            Token tb = bot.authorize("read_logs", new Agent.Options().bindKey(true));
            assertEquals(bot.publicKey, tb.agentKey);
            byte[] body = "{\"q\":\"today\"}".getBytes(StandardCharsets.UTF_8);
            assertEquals("proof_required", reason(assertThrows(Unauthorized.class, () -> g.check(tb, "read_logs", new Guard.Call().body(body)))));
            assertEquals("bad_proof", reason(assertThrows(Unauthorized.class,
                () -> g.check(tb, "read_logs", new Guard.Call().proof(bot.prove(tb, body), "x".getBytes(StandardCharsets.UTF_8))))));
            g.online("127.0.0.1", port);
            g.run(tb, "read_logs", ran::incrementAndGet, new Guard.Call().proof(bot.prove(tb, body), body));
            Guard g2 = new Guard(pub).online("127.0.0.1", port);
            assertEquals("already_used", reason(assertThrows(Unauthorized.class,
                () -> g2.run(tb, "read_logs", ran::incrementAndGet, new Guard.Call().proof(bot.prove(tb, body), body)))));
            assertEquals(3, ran.get());

            // Another key cannot speak for the agent.
            Agent thief = new Agent("bot_java", dir.resolve("thief.key"));
            thief.port = port;
            Response tr = thief.requestAction("read_logs", null);
            assertEquals("signature_rejected", tr.intent.get("purpose"));

            assertTrue(bot.policy().stream().anyMatch(rule -> "wipe_db".equals(rule.get("action")) && "forbidden".equals(rule.get("decision"))));

            // The same key file is read again: same identity.
            assertEquals(bot.publicKey, agent(dir, "bot_java", port).publicKey);
        } finally {
            server.destroy();
            server.waitFor();
        }
    }

    @Test
    void tls() throws Exception {
        assumeTrue(Files.exists(BINARY), "cargo build --bin voidguard_parser requis");
        Path dir = Files.createTempDirectory("voidguard_java_tls_");
        int port = freePort();
        Process server = start(dir, port, "VOIDGUARD_TLS_AUTO=1");
        try {
            Agent bot = agent(dir, "bot_tls", port);
            bot.timeoutMs = 3000;
            System.setProperty("VOIDGUARD_TLS_CA_PATH", "");
            assertThrows(Exception.class, bot::register);   // plain TCP gets nothing
            System.setProperty("VOIDGUARD_TLS_CA_PATH", dir.resolve("voidguard_adn.db.tls_ca.crt").toString());
            assertTrue(bot.register());
            System.setProperty("VOIDGUARD_TLS_SERVER_NAME", "other.example");
            assertThrows(Exception.class, bot::register);   // wrong name: refused
        } finally {
            System.clearProperty("VOIDGUARD_TLS_CA_PATH");
            System.clearProperty("VOIDGUARD_TLS_SERVER_NAME");
            server.destroy();
            server.waitFor();
        }
    }
}
