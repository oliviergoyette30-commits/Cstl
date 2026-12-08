// SPDX-License-Identifier: Apache-2.0
package amthe;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Ed25519 signature of messages (spec section 4), with the JDK only. */
public final class Signing {
    private Signing() {}

    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] PKCS8_PREFIX = HEX.parseHex("302e020100300506032b657004220420");
    private static final byte[] SPKI_PREFIX = HEX.parseHex("302a300506032b6570032100");

    /** `\ | , =` preceded by `\`, line ends written `\n` / `\r` (src/server/audit.rs::esc). */
    public static String escapeSeparators(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\\', '|', ',', '=' -> b.append('\\').append(c);
                default -> b.append(c);
            }
        }
        return b.toString();
    }

    private static String c(String s) {
        return escapeSeparators(Normalizer.normalize(s, Normalizer.Form.NFC));
    }

    /** Code point order (Python sorted(), Rust BTreeMap), not UTF-16 order. */
    static int byCodePoint(String a, String b) {
        int[] x = a.codePoints().toArray(), y = b.codePoints().toArray();
        for (int i = 0; i < Math.min(x.length, y.length); i++) if (x[i] != y[i]) return Integer.compare(x[i], y[i]);
        return Integer.compare(x.length, y.length);
    }

    private static String kv(Map<String, String> f, List<String> skip) {
        TreeMap<String, String> sorted = new TreeMap<>(Signing::byCodePoint);
        f.forEach((k, v) -> { if (!skip.contains(k)) sorted.put(k, v); });
        StringBuilder b = new StringBuilder();
        sorted.forEach((k, v) -> b.append('|').append(c(k)).append('=').append(c(v)));
        return b.toString();
    }

    /** Canonical bytes that are signed (section 4). */
    public static byte[] signingBytes(Message m) {
        List<String> rels = new ArrayList<>();
        for (Map<String, String> r : m.relations) {
            TreeMap<String, String> sorted = new TreeMap<>(Signing::byCodePoint);
            sorted.putAll(r);
            List<String> parts = new ArrayList<>();
            sorted.forEach((k, v) -> parts.add(c(k) + "=" + c(v)));
            rels.add(String.join(",", parts));
        }
        rels.sort(Signing::byCodePoint);
        StringBuilder b = new StringBuilder();
        b.append("VERSION|").append(c(m.version)).append("\nMODE|").append(c(m.mode));
        b.append("\nMETA").append(kv(m.meta, List.of("PARENT_HASH")));
        b.append("\nINTENT").append(kv(m.intent, List.of("signature", "rotation_signature")));
        b.append("\nRELATIONS");
        for (String r : rels) b.append('|').append(r);
        return b.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static PrivateKey privateKeyFromSeed(byte[] seed) {
        if (seed.length != 32) throw new IllegalArgumentException("cle privee Ed25519 : 32 octets attendus");
        byte[] der = new byte[PKCS8_PREFIX.length + 32];
        System.arraycopy(PKCS8_PREFIX, 0, der, 0, PKCS8_PREFIX.length);
        System.arraycopy(seed, 0, der, PKCS8_PREFIX.length, 32);
        try {
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static PublicKey publicKeyFromHex(String hex) {
        String h = hex.strip();
        if (!h.matches("[0-9a-fA-F]{64}")) throw new IllegalArgumentException("cle publique : 64 caracteres hexadecimaux attendus");
        byte[] der = new byte[SPKI_PREFIX.length + 32];
        System.arraycopy(SPKI_PREFIX, 0, der, 0, SPKI_PREFIX.length);
        System.arraycopy(HEX.parseHex(h), 0, der, SPKI_PREFIX.length, 32);
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(e);
        }
    }

    public static String sign(byte[] data, PrivateKey key) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(data);
            return HEX.formatHex(s.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String signMessage(Message m, PrivateKey key) {
        return sign(signingBytes(m), key);
    }

    public static boolean verifyHex(byte[] data, String signatureHex, String publicKeyHex) {
        try {
            if (signatureHex == null || !signatureHex.strip().matches("[0-9a-fA-F]{128}")) return false;
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(publicKeyFromHex(publicKeyHex));
            s.update(data);
            return s.verify(HEX.parseHex(signatureHex.strip()));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    // --- public key from the 32-byte seed (RFC 8032 section 5.1.5) ---
    // The JDK cannot derive it, and the shared key file holds only the seed.
    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger D = BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
    private static final BigInteger BX = new BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202");
    private static final BigInteger BY = new BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960");

    private static BigInteger[] add(BigInteger[] a, BigInteger[] b) {
        BigInteger x1y2 = a[0].multiply(b[1]), y1x2 = a[1].multiply(b[0]);
        BigInteger x1x2 = a[0].multiply(b[0]), y1y2 = a[1].multiply(b[1]);
        BigInteger t = D.multiply(x1x2).multiply(y1y2).mod(P);
        BigInteger x = x1y2.add(y1x2).multiply(BigInteger.ONE.add(t).modInverse(P)).mod(P);
        BigInteger y = y1y2.add(x1x2).multiply(BigInteger.ONE.subtract(t).mod(P).modInverse(P)).mod(P);
        return new BigInteger[] {x, y};
    }

    public static String publicHexFromSeed(byte[] seed) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-512").digest(seed);
            h[0] &= (byte) 248;
            h[31] &= 127;
            h[31] |= 64;
            byte[] le = new byte[32];
            for (int i = 0; i < 32; i++) le[i] = h[31 - i];
            BigInteger a = new BigInteger(1, le);
            BigInteger[] r = {BigInteger.ZERO, BigInteger.ONE}, q = {BX, BY};
            for (int i = 0; i < a.bitLength(); i++) {
                if (a.testBit(i)) r = add(r, q);
                q = add(q, q);
            }
            byte[] y = r[1].toByteArray(), out = new byte[32];
            for (int i = 0; i < y.length && i < 32; i++) out[i] = y[y.length - 1 - i];
            if (r[0].testBit(0)) out[31] |= (byte) 0x80;
            return HEX.formatHex(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
