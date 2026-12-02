package dev.aimini.skinflasher;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.bluetooth.BluetoothDevice;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/**
 * Keeps a foreground service alive during scanning so Android does not throttle
 * BLE callbacks when the activity is not visible.
 */
public class ScanService extends Service {
    public static final String ACTION_SCAN = "dev.aimini.skinflasher.SCAN";
    public static final String ACTION_CONNECT = "dev.aimini.skinflasher.CONNECT";
    private static final String CHANNEL = "scan";
    private static final int NOTI_ID = 1;

    public interface Sink {
        void log(String s);
        void connected(NbBle ble, NbCrypto crypto, SkinUploader uploader);
    }

    private static volatile Sink sink;
    private static volatile NbBle ble;
    private static volatile NbCrypto crypto;
    private static volatile SkinUploader uploader;
    private static volatile BluetoothDevice target;

    public static void bind(Sink s) { sink = s; }
    public static SkinUploader uploader() { return uploader; }
    public static NbBle ble() { return ble; }

    @Override
    public void onCreate() {
        super.onCreate();
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "扫描", NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(ch);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Notification n = new Notification.Builder(this, CHANNEL)
                .setContentTitle("NB Skin Flasher")
                .setContentText("正在扫描/连接车辆")
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTI_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } else {
            startForeground(NOTI_ID, n);
        }

        String action = intent == null ? ACTION_SCAN : intent.getAction();
        if (ACTION_SCAN.equals(action)) {
            new Thread(this::runScan).start();
        }
        return START_NOT_STICKY;
    }

    private void runScan() {
        Sink s = sink;
        try {
            if (s == null) return;
            ble = new NbBle(this, new NbBle.Listener() {
                public void onLog(String line) { Sink k = sink; if (k != null) k.log(line); }
                public void onFrame(byte[] wire) { }
                public void onConnected() { Sink k = sink; if (k != null) k.log("通知通道就绪"); }
                public void onDisconnected() { Sink k = sink; if (k != null) k.log("GATT 断开"); }
            });
            s.log("扫描 23DGF2626J0931 ...");
            target = ble.scan("23DGF", 20000);
            if (target == null) {
                s.log("没找到设备");
                stopSelf();
                return;
            }
            s.log("找到 " + target.getAddress() + "，连接中");
            if (!ble.connect(target, 20000)) {
                s.log("连接失败");
                stopSelf();
                return;
            }
            s.log("已连接，开始握手");
            crypto = new NbCrypto("23DGF2626J0931");
            uploader = new SkinUploader(ble, crypto, "23DGF2626J0931", line -> {
                Sink k = sink;
                if (k != null) k.log(line);
            });

            byte[] comm = new byte[3 + 8 + 32 + 2];
            comm[0] = 0x5A; comm[1] = (byte) 0xA5; comm[2] = (byte) (comm.length - 3);
            comm[3] = 0x3F; comm[4] = 0x3C; comm[5] = 0x5B;
            comm[6] = 0x00; comm[7] = 0x00;
            comm[8] = 0x01; comm[9] = 0x00; comm[10] = 0x00; comm[11] = 0x00;
            int sum = 0;
            for (byte b : comm) sum = (sum + (b & 0xFF)) & 0xFFFF;
            sum = (~sum) & 0xFFFF;
            comm[comm.length - 1] = (byte) ((sum >> 8) & 0xFF);

            ble.drain();
            ble.send(crypto.encryptInitial(comm));
            s.log("TX COMM 0x5B");

            byte[] auth = null;
            long deadline = System.currentTimeMillis() + 8000;
            while (System.currentTimeMillis() < deadline && auth == null) {
                byte[] rx = ble.poll(deadline - System.currentTimeMillis());
                if (rx == null) break;
                if (rx.length < 4 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
                byte[] plain = crypto.decryptInitial(rx);
                s.log("RX " + NbCrypto.hex(plain));
                int cmd = plain[5] & 0xFF;
                if (cmd == 0x5C && plain.length >= 24) {
                    auth = new byte[16];
                    System.arraycopy(plain, 8, auth, 0, 16);
                    s.log("auth_param=" + NbCrypto.hex(auth));
                }
            }
            if (auth == null) {
                s.log("没有拿到 auth_param");
                stopSelf();
                return;
            }
            s.log("AUTH 中 ...");
            boolean ok = uploader.handshake(auth, NbCrypto.hex("BDA7FEC8BFACCC0A"));
            s.log(ok ? "握手成功，可以上传" : "握手失败");
            if (ok && s != null) s.connected(ble, crypto, uploader);
        } catch (Exception e) {
            Sink k = sink;
            if (k != null) k.log("异常: " + e);
        }
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public void onDestroy() {
        if (ble != null) ble.close();
        super.onDestroy();
    }
}
