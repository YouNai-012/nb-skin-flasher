package dev.aimini.skinflasher;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

public class MainActivity extends Activity implements NbBle.Listener {
    private static final String SN = "23DGF2626J0931";
    private static final String PASSWORD_HEX = "BDA7FEC8BFACCC0A";

    private TextView logView;
    private Button scanBtn;
    private Button uploadBtn;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private NbBle ble;
    private NbCrypto crypto;
    private SkinUploader uploader;
    private byte[] skin;
    private int skinId;
    private int skinVer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 48, 24, 24);

        scanBtn = new Button(this);
        scanBtn.setText("1. 扫描并连接车辆");
        scanBtn.setOnClickListener(v -> doConnect());
        root.addView(scanBtn);

        Button pickBtn = new Button(this);
        pickBtn.setText("2. 选择皮肤文件 (.rfs/.bin)");
        pickBtn.setOnClickListener(v -> pickFile());
        root.addView(pickBtn);

        uploadBtn = new Button(this);
        uploadBtn.setText("3. 上传皮肤");
        uploadBtn.setEnabled(false);
        uploadBtn.setOnClickListener(v -> doUpload());
        root.addView(uploadBtn);

        logView = new TextView(this);
        logView.setTextSize(11);
        logView.setPadding(0, 16, 0, 0);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(logView);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        setContentView(root);
        requestBlePermissions();
    }

    private void requestBlePermissions() {
        if (Build.VERSION.SDK_INT >= 31) {
            requestPermissions(new String[]{
                    Manifest.permission.BLUETOOTH_SCAN,
                    Manifest.permission.BLUETOOTH_CONNECT
            }, 1);
        }
    }

    private void log(String s) {
        ui.post(() -> {
            logView.append(s + "\n");
        });
    }

    @Override public void onLog(String line) { log(line); }
    @Override public void onFrame(byte[] wire) { }
    @Override public void onConnected() { log("通知通道就绪"); }
    @Override public void onDisconnected() { log("GATT 断开"); }

    private void doConnect() {
        scanBtn.setEnabled(false);
        new Thread(() -> {
            try {
                ble = new NbBle(this, this);
                log("扫描 " + SN + " ...");
                android.bluetooth.BluetoothDevice dev = ble.scan(SN, 20000);
                if (dev == null) {
                    log("没找到设备");
                    ui.post(() -> scanBtn.setEnabled(true));
                    return;
                }
                log("找到 " + dev.getAddress() + "，连接中");
                if (!ble.connect(dev, 20000)) {
                    log("连接失败");
                    ui.post(() -> scanBtn.setEnabled(true));
                    return;
                }
                log("已连接，开始握手");
                crypto = new NbCrypto(SN);
                uploader = new SkinUploader(ble, crypto, SN, this::log);

                // PRE_COMM: 5B COMM with initial mask, waits for 5C reply carrying auth_param
                byte[] comm = new byte[3 + 3 + 1 + 1 + 2 + 4 + 6];
                comm[0] = 0x5A; comm[1] = (byte) 0xA5; comm[2] = (byte) (comm.length - 3);
                comm[3] = 0x3F; comm[4] = 0x3C; comm[5] = (byte) 0x5B;
                comm[6] = 0x00; comm[7] = 0x00;
                comm[8] = 0x01; comm[9] = 0x00; comm[10] = 0x00; comm[11] = 0x00;
                byte[] wire = crypto.encryptInitial(comm);
                ble.send(wire);
                log("TX COMM 0x5B");

                byte[] auth = null;
                long deadline = System.currentTimeMillis() + 8000;
                while (System.currentTimeMillis() < deadline && auth == null) {
                    byte[] rx = ble.poll(deadline - System.currentTimeMillis());
                    if (rx == null) break;
                    if (rx.length < 4 || rx[0] != 0x5A || rx[1] != (byte) 0xA5) continue;
                    byte[] plain = crypto.decryptInitial(rx);
                    log("RX " + NbCrypto.hex(plain));
                    int cmd = plain[5] & 0xFF;
                    if (cmd == 0x5C && plain.length >= 8 + 16) {
                        auth = new byte[16];
                        System.arraycopy(plain, 8, auth, 0, 16);
                        log("auth_param=" + NbCrypto.hex(auth));
                    }
                }
                if (auth == null) {
                    log("没有拿到 auth_param");
                    ui.post(() -> scanBtn.setEnabled(true));
                    return;
                }
                byte[] password = NbCrypto.hex(PASSWORD_HEX);
                log("AUTH 中 ...");
                if (!uploader.handshake(auth, password)) {
                    log("握手失败");
                    ui.post(() -> scanBtn.setEnabled(true));
                    return;
                }
                log("握手成功，可以上传");
                ui.post(() -> {
                    scanBtn.setEnabled(true);
                    if (skin != null) uploadBtn.setEnabled(true);
                });
            } catch (Exception e) {
                log("异常: " + e);
                ui.post(() -> scanBtn.setEnabled(true));
            }
        }).start();
    }

    private void pickFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        startActivityForResult(i, 2);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == 2 && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            new Thread(() -> {
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    ByteArrayOutputStream buf = new ByteArrayOutputStream();
                    byte[] tmp = new byte[8192];
                    int n;
                    while ((n = in.read(tmp)) > 0) buf.write(tmp, 0, n);
                    skin = buf.toByteArray();
                    skinId = 0x000079e2;
                    skinVer = 0x000d;
                    log("已载入 " + skin.length + " B");
                    ui.post(() -> uploadBtn.setEnabled(uploader != null));
                } catch (Exception e) {
                    log("读取失败: " + e);
                }
            }).start();
        }
    }

    private void doUpload() {
        if (skin == null || uploader == null) {
            Toast.makeText(this, "先连接并选文件", Toast.LENGTH_SHORT).show();
            return;
        }
        uploadBtn.setEnabled(false);
        new Thread(() -> {
            try {
                boolean ok = uploader.upload(skin, skinId, skinVer);
                log(ok ? "上传完成" : "上传失败");
            } catch (Exception e) {
                log("上传异常: " + e);
            }
            ui.post(() -> uploadBtn.setEnabled(true));
        }).start();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (ble != null) ble.close();
    }
}
