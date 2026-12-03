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

        Button probeBtn = new Button(this);
        probeBtn.setText("2b. 只发 fileInfo（不写入）");
        probeBtn.setOnClickListener(v -> doProbe());
        root.addView(probeBtn);

        Button autoBtn = new Button(this);
        autoBtn.setText("2c. 载入内置皮肤文件");
        autoBtn.setOnClickListener(v -> loadFixedSkin());
        root.addView(autoBtn);

        Button finBtn = new Button(this);
        finBtn.setText("4. 只发 CRC 并应用（数据已写完）");
        finBtn.setOnClickListener(v -> doFinish());
        root.addView(finBtn);

        Button iapA = new Button(this);
        iapA.setText("5. IAP 探测：TFT 1.79MB（对照，应回 11）");
        iapA.setOnClickListener(v -> doIapProbe(1791280, "39b9d97bd8e330645092fa072fb59a14"));
        root.addView(iapA);

        Button iapB = new Button(this);
        iapB.setText("5b. IAP 探测：本车 4020032 B（有风险，仅探测）");
        iapB.setOnClickListener(v -> doIapProbe(4020032, "5949941b65983217db9d00e03986922b"));
        root.addView(iapB);

        Button iapC = new Button(this);
        iapC.setText("5c. IAP 探测：密文 4019008 B");
        iapC.setOnClickListener(v -> doIapProbe(4019008, "e146b6c6096ed86ad1c2d69d6eef7f83"));
        root.addView(iapC);

        Button iapD = new Button(this);
        iapD.setText("5d. IAP 探测：明文 4019004 B");
        iapD.setOnClickListener(v -> doIapProbe(4019004, "00e96738c263e67248176c5a4acee16d"));
        root.addView(iapD);

        Button iapE = new Button(this);
        iapE.setText("5e. IAP 探测：DIS 385024 B");
        iapE.setOnClickListener(v -> doIapProbe(385024, "f24be868c400eceb3dfb69e9b6c9d28b"));
        root.addView(iapE);

        Button sweep = new Button(this);
        sweep.setText("6. 命令扫描 0x00-0x10（空载荷）");
        sweep.setOnClickListener(v -> doSweep());
        root.addView(sweep);

        logView = new TextView(this);
        logView.setTextSize(11);
        logView.setPadding(0, 16, 0, 0);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(logView);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        setContentView(root);
        requestPermissions();
    }

    private void requestPermissions() {
        if (Build.VERSION.SDK_INT >= 31) {
            requestPermissions(new String[]{
                    Manifest.permission.BLUETOOTH_SCAN,
                    Manifest.permission.BLUETOOTH_CONNECT,
                    Manifest.permission.POST_NOTIFICATIONS,
                    Manifest.permission.ACCESS_FINE_LOCATION
            }, 1);
        } else {
            requestPermissions(new String[]{
                    Manifest.permission.ACCESS_FINE_LOCATION
            }, 1);
        }
    }

    private void log(String s) {
        android.util.Log.i("NBSF", s);
        ui.post(() -> logView.append(s + "\n"));
    }

    @Override public void onLog(String line) { }
    @Override public void onFrame(byte[] wire) { }
    @Override public void onConnected() { }
    @Override public void onDisconnected() { }

    private void doConnect() {
        scanBtn.setEnabled(false);
        ScanService.bind(new ScanService.Sink() {
            @Override public void log(String s) { MainActivity.this.log(s); }
            @Override public void connected(NbBle b, NbCrypto c, SkinUploader u) {
                ble = b;
                crypto = c;
                uploader = u;
                ui.post(() -> {
                    scanBtn.setEnabled(true);
                    if (skin != null) uploadBtn.setEnabled(true);
                });
            }
        });
        Intent svc = new Intent(this, ScanService.class).setAction(ScanService.ACTION_SCAN);
        startForegroundService(svc);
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

    private void loadFixedSkin() {
        java.io.File f = new java.io.File(getExternalFilesDir(null), "skin.rfs");
        new Thread(() -> {
            try {
                skin = java.nio.file.Files.readAllBytes(f.toPath());
                skinId = 0x000079e2;
                skinVer = 0x000d;
                log("已载入内置皮肤 " + skin.length + " B 来自 " + f);
                ui.post(() -> uploadBtn.setEnabled(uploader != null));
            } catch (Exception e) {
                log("载入失败: " + e + " 路径=" + f);
            }
        }).start();
    }

    private void doSweep() {
        if (uploader == null) {
            Toast.makeText(this, "先连接车辆", Toast.LENGTH_SHORT).show();
            return;
        }
        new Thread(() -> {
            try {
                uploader.scanCommands(0x00, 0x10, this::log);
                log("扫描完成");
            } catch (Exception e) {
                log("扫描异常: " + e);
            }
        }).start();
    }

    private void doIapProbe(int size, String md5Hex) {
        if (uploader == null) {
            Toast.makeText(this, "先连接车辆", Toast.LENGTH_SHORT).show();
            return;
        }
        new Thread(() -> {
            try {
                int st = uploader.probeIap(size, NbCrypto.hex(md5Hex));
                log("IAP 探测结果 status=" + st);
            } catch (Exception e) {
                log("IAP 探测异常: " + e);
            }
        }).start();
    }

    private void doFinish() {
        if (uploader == null) {
            Toast.makeText(this, "先连接车辆", Toast.LENGTH_SHORT).show();
            return;
        }
        new Thread(() -> {
            try {
                boolean ok = uploader.finish(skinId, skinVer);
                log(ok ? "完成" : "应用失败");
            } catch (Exception e) {
                log("应用异常: " + e);
            }
        }).start();
    }

    private void doProbe() {
        if (skin == null || uploader == null) {
            Toast.makeText(this, "先连接并选文件", Toast.LENGTH_SHORT).show();
            return;
        }
        new Thread(() -> {
            try {
                boolean ok = uploader.probeInfo(skin, skinId, skinVer);
                log(ok ? "fileInfo 被接受" : "fileInfo 被拒或无响应");
            } catch (Exception e) {
                log("fileInfo 异常: " + e);
            }
        }).start();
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
        ScanService.bind(null);
    }
}
