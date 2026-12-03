package dev.aimini.skinflasher;

import java.util.Arrays;

/**
 * Ninebot TFT command protocol: session handshake and skin file transfer.
 *
 * Frame plaintext: 5A A5 LEN | BT_ID TARGET CMD INDEX | PAYLOAD
 * On-wire frame:   same header | encrypted body | MAC[4] | COUNTER[2]
 */
public final class SkinUploader {
    public static final int CMD_ACK = 0x01;
    public static final int CMD_COMM = 0x5B;
    public static final int CMD_SET_PWD = 0x5C;
    public static final int CMD_AUTH = 0x5D;
    public static final int CMD_FILE_INFO = 0x76;
    public static final int CMD_FILE_WRITE = 0x77;
    public static final int CMD_FILE_CRC = 0x78;
    public static final int CMD_FILE_SET = 0x8B;

    private static final byte BT_ID = 0x3E;
    private static final byte TARGET_BLE = 0x04;
    private static final byte TARGET_DASH = 0x23;
    private static final int CHUNK = 128;

    private byte target = TARGET_BLE;

    public interface Log {
        void line(String s);
    }

    private final NbBle ble;
    private final NbCrypto crypto;
    private final String sn;
    private final Log log;
    private int counter = 2;

    public SkinUploader(NbBle ble, NbCrypto crypto, String sn, Log log) {
        this.ble = ble;
        this.crypto = crypto;
        this.sn = sn;
        this.log = log;
    }

    // ---- frame building ----

    private byte[] frame(int cmd, int index, byte[] payload) {
        int plen = payload == null ? 0 : payload.length;
        byte[] f = new byte[7 + plen];
        f[0] = 0x5A;
        f[1] = (byte) 0xA5;
        f[2] = (byte) plen;
        f[3] = BT_ID;
        f[4] = target;
        f[5] = (byte) cmd;
        f[6] = (byte) (index & 0xFF);
        if (payload != null) System.arraycopy(payload, 0, f, 7, plen);
        return f;
    }

    private byte[] sendAndWait(int cmd, int index, byte[] payload, long timeoutMs) throws Exception {
        byte[] plain = frame(cmd, index, payload);
        int used = counter++;
        byte[] wire = crypto.encryptFrame(used, plain);
        ble.drain();
        ble.send(wire);
        log.line("TX cmd=" + Integer.toHexString(cmd) + " idx=" + index + " ctr=" + used + " len=" + wire.length);

        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            byte[] rx = ble.poll(deadline - System.currentTimeMillis());
            if (rx == null) break;
            if (rx.length < 4 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
            byte[] plainRx = crypto.decryptFrame(rx);
            if (plainRx.length >= 8) {
                int rcmd = plainRx[5] & 0xFF;
                int ridx = plainRx[6] & 0xFF;
                log.line("RX cmd=" + Integer.toHexString(rcmd) + " idx=" + ridx + " raw=" + NbCrypto.hex(plainRx));
                return plainRx;
            }
        }
        return null;
    }

    /**
     * Login handshake: AUTH frame carries the 14-byte vehicle serial, encrypted with
     * the session key derived from (password, auth_param).
     */
    /**
     * Probe the dashboard IAP entry: cmd 0x07 carries firmware size (LE32) and MD5.
     * The display answers cmd 0x0b with the status in its index byte. Nothing is written.
     */
    public int probeIap(int firmwareSize, byte[] md5) throws Exception {
        target = TARGET_DASH;
        byte[] payload = new byte[20];
        payload[0] = (byte) (firmwareSize & 0xFF);
        payload[1] = (byte) ((firmwareSize >> 8) & 0xFF);
        payload[2] = (byte) ((firmwareSize >> 16) & 0xFF);
        payload[3] = (byte) ((firmwareSize >> 24) & 0xFF);
        System.arraycopy(md5, 0, payload, 4, 16);

        byte[] plain = new byte[8 + payload.length];
        plain[0] = 0x5A; plain[1] = (byte) 0xA5; plain[2] = (byte) payload.length;
        plain[3] = BT_ID; plain[4] = target; plain[5] = 0x07; plain[6] = 0x00;
        plain[7] = 0x00;
        System.arraycopy(payload, 0, plain, 8, payload.length);

        int used = counter++;
        byte[] wire = crypto.encryptFrame(used, plain);
        ble.drain();
        ble.send(wire);
        log.line("TX IAP BEGIN size=" + firmwareSize + " ctr=" + used);

        long deadline = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < deadline) {
            byte[] rx = ble.poll(deadline - System.currentTimeMillis());
            if (rx == null) break;
            if (rx.length < 4 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
            byte[] p = crypto.decryptFrame(rx);
            log.line("RX " + NbCrypto.hex(p));
            if (p.length >= 7 && p[3] == TARGET_DASH && p[5] == 0x0B) {
                int status = p[6] & 0xFF;
                log.line("IAP status=" + status);
                return status;
            }
        }
        log.line("IAP 无回包");
        return -1;
    }

    /**
     * Sweep command codes toward the dashboard board with an empty payload and
     * record which ones answer. Empty payloads cannot carry an erase or write request.
     */
    public void scanCommands(int from, int to, Log out) throws Exception {
        target = TARGET_DASH;
        for (int cmd = from; cmd <= to; cmd++) {
            byte[] plain = new byte[8];
            plain[0] = 0x5A; plain[1] = (byte) 0xA5; plain[2] = 0x00;
            plain[3] = BT_ID; plain[4] = target; plain[5] = (byte) cmd; plain[6] = 0x00;
            plain[7] = 0x00;
            int used = counter++;
            byte[] wire = crypto.encryptFrame(used, plain);
            ble.drain();
            try {
                ble.send(wire);
            } catch (Exception e) {
                out.line(String.format("cmd %02x send fail %s", cmd, e.getMessage()));
                continue;
            }
            long deadline = System.currentTimeMillis() + 1200;
            boolean answered = false;
            while (System.currentTimeMillis() < deadline) {
                byte[] rx = ble.poll(deadline - System.currentTimeMillis());
                if (rx == null) break;
                if (rx.length < 7 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
                byte[] p = crypto.decryptFrame(rx);
                out.line(String.format("cmd %02x -> src %02x dst %02x cmd %02x idx %02x pl %s",
                        cmd, p[3], p[4], p[5], p[6], NbCrypto.hex(p).substring(14)));
                answered = true;
                break;
            }
            if (!answered) {
                out.line(String.format("cmd %02x -> no reply", cmd));
            }
        }
    }

    public boolean authenticate(byte[] serialBytes) throws Exception {
        byte[] plain = new byte[7 + serialBytes.length];
        plain[0] = 0x5A; plain[1] = (byte) 0xA5; plain[2] = (byte) serialBytes.length;
        plain[3] = BT_ID; plain[4] = TARGET_BLE; plain[5] = (byte) CMD_AUTH; plain[6] = 0x00;
        System.arraycopy(serialBytes, 0, plain, 7, serialBytes.length);

        byte[] wire = crypto.encryptFrame(counter++, plain);
        ble.drain();
        ble.send(wire);
        log.line("TX AUTH ctr=" + (counter - 1) + " wire=" + NbCrypto.hex(wire));

        long deadline = System.currentTimeMillis() + 6000;
        while (System.currentTimeMillis() < deadline) {
            byte[] rx = ble.poll(deadline - System.currentTimeMillis());
            if (rx == null) break;
            if (rx.length < 4 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
            byte[] plainRx = crypto.decryptFrame(rx);
            log.line("RX " + NbCrypto.hex(plainRx));
            if (plainRx.length >= 7 && plainRx[3] == TARGET_BLE && plainRx[5] == (byte) CMD_AUTH) {
                boolean ok = plainRx[6] == 1;
                log.line(ok ? "AUTH 通过" : "AUTH 被拒");
                return ok;
            }
        }
        log.line("AUTH 无回包");
        return false;
    }

    // ---- skin transfer ----

    /** Send only fileInfo and report what the display answers. Writes nothing. */
    public boolean probeInfo(byte[] skin, int skinId, int skinVer) throws Exception {
        target = TARGET_DASH;
        byte[] md5 = NbCrypto.md5(skin);
        log.line("皮肤 " + skin.length + " B md5=" + NbCrypto.hex(md5));
        byte[] info = new byte[4 + 1 + 4 + 2 + 16];
        int size = skin.length;
        info[0] = (byte) (size & 0xFF);
        info[1] = (byte) ((size >> 8) & 0xFF);
        info[2] = (byte) ((size >> 16) & 0xFF);
        info[3] = (byte) ((size >> 24) & 0xFF);
        info[4] = 0x01;
        info[5] = (byte) (skinId & 0xFF);
        info[6] = (byte) ((skinId >> 8) & 0xFF);
        info[7] = (byte) ((skinId >> 16) & 0xFF);
        info[8] = (byte) ((skinId >> 24) & 0xFF);
        info[9] = (byte) (skinVer & 0xFF);
        info[10] = (byte) ((skinVer >> 8) & 0xFF);
        System.arraycopy(md5, 0, info, 11, 16);

        byte[] r = sendAndWait(CMD_FILE_INFO, 1, info, 6000);
        if (r == null) {
            log.line("fileInfo 无回包");
            return false;
        }
        log.line("fileInfo 回包 " + NbCrypto.hex(r));
        return true;
    }

    /** Final stage only: send the file CRC and apply. Used when the blocks are already written. */
    public boolean finish(int skinId, int skinVer) throws Exception {
        target = TARGET_DASH;
        byte[] r = sendAndWait(CMD_FILE_CRC, 0, NbCrypto.hex("73331bfb"), 6000);
        if (r == null) {
            log.line("fileCRC 无回包");
            return false;
        }
        log.line("CRC 已确认: " + NbCrypto.hex(r));

        byte[] set = new byte[6];
        set[0] = (byte) (skinId & 0xFF);
        set[1] = (byte) ((skinId >> 8) & 0xFF);
        set[2] = (byte) ((skinId >> 16) & 0xFF);
        set[3] = (byte) ((skinId >> 24) & 0xFF);
        set[4] = (byte) (skinVer & 0xFF);
        set[5] = (byte) ((skinVer >> 8) & 0xFF);
        byte[] sr = sendAndWait(CMD_FILE_SET, 1, set, 6000);
        if (sr == null) {
            log.line("fileSet 无回包");
            return false;
        }
        log.line("fileSet 回包: " + NbCrypto.hex(sr));
        log.line("皮肤已应用");
        return true;
    }

    public boolean upload(byte[] skin, int skinId, int skinVer) throws Exception {
        target = TARGET_DASH;
        byte[] md5 = NbCrypto.md5(skin);
        log.line("皮肤 " + skin.length + " B md5=" + NbCrypto.hex(md5));

        // fileInfo: size(4) | 01 | id(4) | ver(2) | md5(16)
        byte[] info = new byte[4 + 1 + 4 + 2 + 16];
        int size = skin.length;
        info[0] = (byte) (size & 0xFF);
        info[1] = (byte) ((size >> 8) & 0xFF);
        info[2] = (byte) ((size >> 16) & 0xFF);
        info[3] = (byte) ((size >> 24) & 0xFF);
        info[4] = 0x01;
        info[5] = (byte) (skinId & 0xFF);
        info[6] = (byte) ((skinId >> 8) & 0xFF);
        info[7] = (byte) ((skinId >> 16) & 0xFF);
        info[8] = (byte) ((skinId >> 24) & 0xFF);
        info[9] = (byte) (skinVer & 0xFF);
        info[10] = (byte) ((skinVer >> 8) & 0xFF);
        System.arraycopy(md5, 0, info, 11, 16);

        byte[] r = sendAndWait(CMD_FILE_INFO, 1, info, 4000);
        if (r == null) {
            log.line("fileInfo 无回包，中止");
            return false;
        }
        log.line("fileInfo 已确认，开始写入 " + ((skin.length + CHUNK - 1) / CHUNK) + " 块");

        int total = (skin.length + CHUNK - 1) / CHUNK;
        for (int i = 0; i < total; i++) {
            int off = i * CHUNK;
            int n = Math.min(CHUNK, skin.length - off);
            byte[] block = new byte[n];
            System.arraycopy(skin, off, block, 0, n);
            byte[] ack = sendAndWait(CMD_FILE_WRITE, i, block, 4000);
            if (ack == null) {
                log.line("块 " + i + " 无回包，中止");
                return false;
            }
            if (i % 200 == 0 || i == total - 1) {
                log.line("写入 " + (i + 1) + "/" + total);
            }
        }

        byte[] crcReply = sendAndWait(CMD_FILE_CRC, 0, NbCrypto.hex("73331bfb"), 6000);
        if (crcReply == null) {
            log.line("fileCRC 无回包");
            return false;
        }
        log.line("CRC 已确认");

        byte[] set = new byte[6];
        set[0] = (byte) (skinId & 0xFF);
        set[1] = (byte) ((skinId >> 8) & 0xFF);
        set[2] = (byte) ((skinId >> 16) & 0xFF);
        set[3] = (byte) ((skinId >> 24) & 0xFF);
        set[4] = (byte) (skinVer & 0xFF);
        set[5] = (byte) ((skinVer >> 8) & 0xFF);

        byte[] setReply = sendAndWait(CMD_FILE_SET, 1, set, 6000);
        if (setReply == null) {
            log.line("fileSet 无回包");
            return false;
        }
        log.line("皮肤已设置：id=" + Integer.toHexString(skinId) + " ver=" + skinVer);
        return true;
    }

    public void resetCounter() { counter = 1; }
}
