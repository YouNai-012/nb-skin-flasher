package dev.aimini.skinflasher;

import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encryption2 for Ninebot vehicles: AES-128 CTR keystream + CBC-MAC, SHA-1 key derivation.
 * Frame: 5A A5 LEN | encrypted(BT_ID TARGET CMD INDEX PAYLOAD) | MAC[4] | COUNTER[2]
 */
public final class NbCrypto {
    private static final byte[] FW_DATA = hex("97CFB802844143DE56002B3B34780A5D");

    private final byte[] initialMask;
    private byte[] sessionKey;
    private byte[] authParam;

    public NbCrypto(String bleName) {
        byte[] name16 = pad16(ascii(bleName));
        initialMask = aesBlock(Arrays.copyOf(sha1(concat(name16, FW_DATA)), 16), FW_DATA);
    }

    public byte[] initialMask() { return initialMask; }

    public void establish(byte[] password16, byte[] auth16) {
        sessionKey = Arrays.copyOf(sha1(concat(password16, auth16)), 16);
        authParam = Arrays.copyOf(auth16, 16);
    }

    public boolean hasSession() { return sessionKey != null; }

    /** Encrypt a plaintext frame with the pre-session mask; tail is 00 00 CSUM_LE 00 00. */
    public byte[] encryptInitial(byte[] plain) {
        byte[] body = Arrays.copyOfRange(plain, 3, plain.length);
        for (int i = 0; i < body.length; i++) {
            body[i] ^= initialMask[i & 15];
        }
        int sum = 0;
        for (int i = 3; i < plain.length; i++) sum = (sum + (plain[i] & 0xFF)) & 0xFFFF;
        int comp = (~sum) & 0xFFFF;
        byte[] out = new byte[3 + body.length + 6];
        System.arraycopy(plain, 0, out, 0, 3);
        System.arraycopy(body, 0, out, 3, body.length);
        out[out.length - 4] = (byte) (comp & 0xFF);
        out[out.length - 3] = (byte) ((comp >> 8) & 0xFF);
        return out;
    }

    public byte[] decryptInitial(byte[] wire) {
        byte[] out = Arrays.copyOf(wire, wire.length - 6);
        for (int i = 3; i < out.length; i++) {
            out[i] ^= initialMask[(i - 3) & 15];
        }
        return out;
    }

    public byte[] encryptFrame(int counter, byte[] plain) {
        byte[] body = Arrays.copyOfRange(plain, 3, plain.length);
        byte[] enc = counterXor(counter, body);
        byte[] mac = mac(counter, plain);
        byte[] out = new byte[3 + enc.length + 6];
        System.arraycopy(plain, 0, out, 0, 3);
        System.arraycopy(enc, 0, out, 3, enc.length);
        System.arraycopy(mac, 0, out, 3 + enc.length, 4);
        out[out.length - 2] = (byte) ((counter >> 8) & 0xFF);
        out[out.length - 1] = (byte) (counter & 0xFF);
        return out;
    }

    public byte[] decryptFrame(byte[] wire) {
        int counter = ((wire[wire.length - 2] & 0xFF) << 8) | (wire[wire.length - 1] & 0xFF);
        byte[] body = counterXor(counter, Arrays.copyOfRange(wire, 3, wire.length - 6));
        byte[] plain = new byte[3 + body.length];
        System.arraycopy(wire, 0, plain, 0, 3);
        System.arraycopy(body, 0, plain, 3, body.length);
        return plain;
    }

    private byte[] nonce(int counter) {
        byte[] n = new byte[13];
        n[2] = (byte) ((counter >> 8) & 0xFF);
        n[3] = (byte) (counter & 0xFF);
        System.arraycopy(authParam, 0, n, 4, 8);
        return n;
    }

    private byte[] counterXor(int counter, byte[] body) {
        byte[] nonce = nonce(counter);
        byte[] out = new byte[body.length];
        int blockIndex = 1;
        for (int off = 0; off < body.length; off += 16) {
            byte[] block = new byte[16];
            block[0] = 1;
            System.arraycopy(nonce, 0, block, 1, 13);
            block[15] = (byte) (blockIndex & 0xFF);
            byte[] mask = aesBlock(sessionKey, block);
            int n = Math.min(16, body.length - off);
            for (int i = 0; i < n; i++) out[off + i] = (byte) (body[off + i] ^ mask[i]);
            blockIndex++;
        }
        return out;
    }

    private byte[] mac(int counter, byte[] plain) {
        byte[] nonce = nonce(counter);
        byte[] block = new byte[16];
        block[0] = 0x59;
        System.arraycopy(nonce, 0, block, 1, 13);
        block[15] = (byte) ((plain.length - 3) & 0xFF);
        byte[] state = aesBlock(sessionKey, block);

        // header is only 3 bytes; XOR into the state without padding
        for (int i = 0; i < 3; i++) state[i] ^= plain[i];
        state = aesBlock(sessionKey, state);

        // body chunks: XOR only the valid bytes of the tail block
        for (int off = 3; off < plain.length; off += 16) {
            int n = Math.min(16, plain.length - off);
            for (int i = 0; i < n; i++) state[i] ^= plain[off + i];
            state = aesBlock(sessionKey, state);
        }

        byte[] maskBlock = new byte[16];
        maskBlock[0] = 1;
        System.arraycopy(nonce, 0, maskBlock, 1, 13);
        byte[] mask = aesBlock(sessionKey, maskBlock);
        byte[] tag = new byte[4];
        for (int i = 0; i < 4; i++) tag[i] = (byte) (state[i] ^ mask[i]);
        return tag;
    }

    // ---- primitives ----

    public static byte[] aesBlock(byte[] key, byte[] block) {
        try {
            Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(block);
        } catch (Exception e) {
            throw new RuntimeException("aes", e);
        }
    }

    public static byte[] sha1(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-1").digest(data);
        } catch (Exception e) {
            throw new RuntimeException("sha1", e);
        }
    }

    public static byte[] md5(byte[] data) {
        try {
            return MessageDigest.getInstance("MD5").digest(data);
        } catch (Exception e) {
            throw new RuntimeException("md5", e);
        }
    }

    public static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static byte[] ascii(String s) {
        byte[] out = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) out[i] = (byte) (s.charAt(i) & 0x7F);
        return out;
    }

    private static byte[] pad16(byte[] b) {
        byte[] out = new byte[16];
        System.arraycopy(b, 0, out, 0, Math.min(16, b.length));
        return out;
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) out[i] = (byte) (a[i] ^ b[i]);
        return out;
    }
}
