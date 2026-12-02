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

    private static final byte BT_ID = 0x3F;
    private static final byte TARGET = 0x3C;
    private static final int CHUNK = 128;

    public interface Log {
        void line(String s);
    }

    private final NbBle ble;
    private final NbCrypto crypto;
    private final String sn;
    private final Log log;
    private int counter = 1;

    public SkinUploader(NbBle ble, NbCrypto crypto, String sn, Log log) {
        this.ble = ble;
        this.crypto = crypto;
        this.sn = sn;
        this.log = log;
    }

    // ---- frame building ----

    private byte[] frame(int cmd, int index, byte[] payload) {
        int bodyLen = 3 + 1 + 1 + 2 + (payload == null ? 0 : payload.length);
        int len = bodyLen + 6;
        byte[] f = new byte[3 + len];
        f[0] = 0x5A;
        f[1] = (byte) 0xA5;
        f[2] = (byte) len;
        f[3] = BT_ID;
        f[4] = TARGET;
        f[5] = (byte) cmd;
        f[6] = (byte) ((index >> 8) & 0xFF);
        f[7] = (byte) (index & 0xFF);
        if (payload != null) System.arraycopy(payload, 0, f, 8, payload.length);
        return f;
    }

    private byte[] sendAndWait(int cmd, int index, byte[] payload, long timeoutMs) throws Exception {
        byte[] plain = frame(cmd, index, payload);
        byte[] wire = counter < 2 ? crypto.encryptInitial(plain) : crypto.encryptFrame(counter, plain);
        if (counter >= 2) counter++;
        ble.drain();
        ble.send(wire);
        log.line("TX cmd=" + Integer.toHexString(cmd) + " idx=" + index + " len=" + wire.length);

        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            byte[] rx = ble.poll(deadline - System.currentTimeMillis());
            if (rx == null) break;
            if (rx.length < 4 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
            byte[] plainRx = counter < 3 ? crypto.decryptInitial(rx) : crypto.decryptFrame(rx);
            if (plainRx.length >= 8) {
                int rcmd = plainRx[5] & 0xFF;
                int ridx = ((plainRx[6] & 0xFF) << 8) | (plainRx[7] & 0xFF);
                log.line("RX cmd=" + Integer.toHexString(rcmd) + " idx=" + ridx + " raw=" + NbCrypto.hex(plainRx));
                return plainRx;
            }
        }
        return null;
    }

    // ---- handshake ----

    /**
     * @param auth16 auth_param from PRE_COMM reply
     * @param password16 vehicle password (ASCII hex "BDA7FEC8BFACCC0A")
     */
    public boolean handshake(byte[] auth16, byte[] password16) throws Exception {
        crypto.establish(password16, auth16);

        // AUTH: header + password + auth_param + crc16
        byte[] payload = new byte[16 + 16 + 2];
        System.arraycopy(password16, 0, payload, 0, 16);
        System.arraycopy(auth16, 0, payload, 16, 16);
        int sum = 0;
        for (byte b : payload) sum = (sum + (b & 0xFF)) & 0xFFFF;
        payload[32] = (byte) (sum & 0xFF);
        payload[33] = (byte) ((sum >> 8) & 0xFF);

        byte[] reply = sendAndWait(CMD_AUTH, 0, payload, 3000);
        if (reply == null) {
            log.line("AUTH 无回包");
            return false;
        }
        int rcmd = reply[5] & 0xFF;
        log.line("AUTH 回包 cmd=" + Integer.toHexString(rcmd));
        return rcmd == CMD_AUTH || rcmd == CMD_ACK;
    }

    // ---- skin transfer ----

    public boolean upload(byte[] skin, int skinId, int skinVer) throws Exception {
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

        byte[] crcReply = sendAndWait(CMD_FILE_CRC, 0, new byte[0], 6000);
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

        byte[] setReply = sendAndWait(CMD_FILE_SET, 0, set, 6000);
        if (setReply == null) {
            log.line("fileSet 无回包");
            return false;
        }
        log.line("皮肤已设置：id=" + Integer.toHexString(skinId) + " ver=" + skinVer);
        return true;
    }

    public void resetCounter() { counter = 1; }
}
