package dev.aimini.skinflasher;

import android.annotation.SuppressLint;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCallback;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattDescriptor;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;

import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.Context;
import android.os.Build;
import android.os.ParcelUuid;

import java.util.Collections;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * BLE transport for the Ninebot TFT command channel.
 * Write to the TX characteristic, receive on the notify characteristic.
 */
public class NbBle {
    public interface Listener {
        void onLog(String line);
        void onFrame(byte[] wire);
        void onConnected();
        void onDisconnected();
    }

    private static final UUID SERVICE_UUID = UUID.fromString("00006e40-0000-1000-8000-00805f9b34fb");
    private static final UUID TX_UUID = UUID.fromString("00006e40-0002-1000-8000-00805f9b34fb");
    private static final UUID RX_UUID = UUID.fromString("00006e40-0004-1000-8000-00805f9b34fb");
    private static final UUID CCCD_UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb");

    private final Context context;
    private final Listener listener;
    private BluetoothGatt gatt;
    private BluetoothGattCharacteristic tx;
    private BluetoothGattCharacteristic rx;
    private final java.util.List<BluetoothGattCharacteristic> notifyChars = new java.util.ArrayList<>();
    private int notifyIndex;
    private volatile int lastWriteStatus = -1;
    private final LinkedBlockingQueue<byte[]> inbound = new LinkedBlockingQueue<>();
    private volatile boolean notifyReady;
    private CountDownLatch mtuLatch = new CountDownLatch(1);

    public NbBle(Context context, Listener listener) {
        this.context = context;
        this.listener = listener;
    }

    /** Scan without any filter, logging every device found. Returns the first name match or null. */
    @SuppressLint("MissingPermission")
    public BluetoothDevice scan(String namePrefix, long timeoutMs) throws Exception {
        BluetoothManager bm = (BluetoothManager) context.getSystemService(Context.BLUETOOTH_SERVICE);
        BluetoothAdapter adapter = bm.getAdapter();
        if (adapter == null) throw new IllegalStateException("没有蓝牙适配器");
        if (!adapter.isEnabled()) throw new IllegalStateException("蓝牙未开启");
        listener.onLog("蓝牙状态: enabled=" + adapter.isEnabled());

        BluetoothLeScanner scanner = adapter.getBluetoothLeScanner();
        if (scanner == null) throw new IllegalStateException("扫描器为空（权限？蓝牙关闭？）");

        CountDownLatch found = new CountDownLatch(1);
        final BluetoothDevice[] result = new BluetoothDevice[1];
        final java.util.Set<String> seen = new java.util.HashSet<>();
        final int[] total = {0};

        ScanCallback cb = new ScanCallback() {
            @Override
            public void onScanResult(int callbackType, ScanResult r) {
                total[0]++;
                String name = r.getDevice().getName();
                String addr = r.getDevice().getAddress();
                String key = addr + "|" + name;
                if (seen.add(key)) {
                    listener.onLog("DEV " + addr + " rssi=" + r.getRssi() + " name=" + name);
                }
                if (result[0] == null && name != null && name.toUpperCase().startsWith(namePrefix)) {
                    result[0] = r.getDevice();
                    found.countDown();
                }
            }

            @Override
            public void onBatchScanResults(java.util.List<ScanResult> results) {
                for (ScanResult r : results) onScanResult(ScanSettings.CALLBACK_TYPE_ALL_MATCHES, r);
            }

            @Override
            public void onScanFailed(int errorCode) {
                listener.onLog("扫描失败 code=" + errorCode + "（1=权限 2=重复扫描 3=注册过多 4=硬件）");
                found.countDown();
            }
        };

        ScanSettings settings = new ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
                .setMatchMode(ScanSettings.MATCH_MODE_AGGRESSIVE)
                .build();
        listener.onLog("开始扫描（无过滤）");
        scanner.startScan(null, settings, cb);
        try {
            found.await(timeoutMs, TimeUnit.MILLISECONDS);
        } finally {
            scanner.stopScan(cb);
            listener.onLog("扫描结束，共回调 " + total[0] + " 次，唯一设备 " + seen.size());
        }
        return result[0];
    }

    @SuppressLint("MissingPermission")
    public boolean connect(BluetoothDevice device, long timeoutMs) throws Exception {
        CountDownLatch connected = new CountDownLatch(1);
        gatt = device.connectGatt(context, false, new BluetoothGattCallback() {
            @Override
            public void onConnectionStateChange(BluetoothGatt g, int status, int newState) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    listener.onLog("GATT 已连接，发现服务");
                    g.discoverServices();
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    listener.onDisconnected();
                    connected.countDown();
                }
            }

            @Override
            public void onServicesDiscovered(BluetoothGatt g, int status) {
                for (BluetoothGattService s : g.getServices()) {
                    listener.onLog("SVC " + s.getUuid());
                    for (BluetoothGattCharacteristic c : s.getCharacteristics()) {
                        listener.onLog("   CHR " + c.getUuid() + " props=" + Integer.toHexString(c.getProperties()));
                    }
                }
                BluetoothGattService svc = null;
                // DashX drives the scooter through the Nordic UART service; the Ninebot
                // hospitality service is only an alias on this board.
                for (BluetoothGattService s : g.getServices()) {
                    if (s.getUuid().toString().toLowerCase().startsWith("6e400001-b5a3")) {
                        svc = s;
                        break;
                    }
                }
                if (svc == null) {
                    for (BluetoothGattService s : g.getServices()) {
                        if (s.getUuid().toString().toLowerCase().contains("006e-696e65626f74")) {
                            svc = s;
                            break;
                        }
                    }
                }
                if (svc == null) {
                    listener.onLog("没有任何 6e40 服务");
                    connected.countDown();
                    return;
                }
                listener.onLog("选中服务 " + svc.getUuid());
                tx = null;
                rx = null;
                for (BluetoothGattCharacteristic c : svc.getCharacteristics()) {
                    String u = c.getUuid().toString().toLowerCase();
                    boolean write = (c.getProperties() & BluetoothGattCharacteristic.PROPERTY_WRITE) != 0
                            || (c.getProperties() & BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE) != 0;
                    boolean notify = (c.getProperties() & BluetoothGattCharacteristic.PROPERTY_NOTIFY) != 0
                            || (c.getProperties() & BluetoothGattCharacteristic.PROPERTY_INDICATE) != 0;
                    if (write && tx == null) tx = c;
                    if (notify && rx == null) rx = c;
                }
                if (tx == null || rx == null) {
                    listener.onLog("服务里没找到可写/可通知特征");
                    connected.countDown();
                    return;
                }
                listener.onLog("TX=" + tx.getUuid() + " RX=" + rx.getUuid());
                notifyChars.clear();
                for (BluetoothGattService s : g.getServices()) {
                    if (!s.getUuid().toString().toLowerCase().contains("6e40")) continue;
                    for (BluetoothGattCharacteristic c : s.getCharacteristics()) {
                        int p = c.getProperties();
                        if ((p & BluetoothGattCharacteristic.PROPERTY_NOTIFY) != 0
                                || (p & BluetoothGattCharacteristic.PROPERTY_INDICATE) != 0) {
                            notifyChars.add(c);
                            listener.onLog("订阅通知 " + c.getUuid());
                        }
                    }
                }
                if (notifyChars.isEmpty()) {
                    listener.onLog("没有任何 notify 特征");
                    connected.countDown();
                    return;
                }
                g.requestMtu(247);
            }

            @Override
            public void onMtuChanged(BluetoothGatt g, int mtu, int status) {
                listener.onLog("MTU=" + mtu);
                notifyIndex = 0;
                subscribeNext(g);
            }

            private void subscribeNext(BluetoothGatt g) {
                if (notifyIndex >= notifyChars.size()) {
                    notifyReady = true;
                    listener.onConnected();
                    connected.countDown();
                    return;
                }
                BluetoothGattCharacteristic c = notifyChars.get(notifyIndex);
                g.setCharacteristicNotification(c, true);
                BluetoothGattDescriptor cccd = c.getDescriptor(CCCD_UUID);
                if (cccd == null) {
                    listener.onLog("CCCD 缺失 " + c.getUuid());
                    notifyIndex++;
                    subscribeNext(g);
                    return;
                }
                if (Build.VERSION.SDK_INT >= 33) {
                    g.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);
                } else {
                    cccd.setValue(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE);
                    g.writeDescriptor(cccd);
                }
            }

            @Override
            public void onDescriptorWrite(BluetoothGatt g, BluetoothGattDescriptor d, int status) {
                listener.onLog("CCCD " + d.getCharacteristic().getUuid() + " status=" + status);
                notifyIndex++;
                subscribeNext(g);
            }

            @Override
            public void onCharacteristicWrite(BluetoothGatt g, BluetoothGattCharacteristic c, int status) {
                lastWriteStatus = status;
            }

            @Override
            public void onCharacteristicChanged(BluetoothGatt g, BluetoothGattCharacteristic c) {
                byte[] v = c.getValue();
                if (v != null && v.length > 0) {
                    inbound.offer(v.clone());
                    listener.onFrame(v.clone());
                }
            }

            private void setNotifyUnused(BluetoothGatt g) {
                if (Build.VERSION.SDK_INT >= 33) {
                    g.setCharacteristicNotification(rx, true);
                } else {
                    g.setCharacteristicNotification(rx, true);
                }
                notifyReady = true;
                listener.onConnected();
                connected.countDown();
            }
        });
        boolean ok = connected.await(timeoutMs, TimeUnit.MILLISECONDS);
        return ok && notifyReady;
    }

    /** Send one wire frame, splitting it into MTU-sized writes. */
    @SuppressLint("MissingPermission")
    public void send(byte[] wire) throws Exception {
        int chunk = 244;
        for (int off = 0; off < wire.length; off += chunk) {
            int n = Math.min(chunk, wire.length - off);
            byte[] part = new byte[n];
            System.arraycopy(wire, off, part, 0, n);
            lastWriteStatus = -1;
            boolean written;
            int writeType = (tx.getProperties() & BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE) != 0
                    ? BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    : BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT;
            if (Build.VERSION.SDK_INT >= 33) {
                written = gatt.writeCharacteristic(tx, part, writeType) == BluetoothGatt.GATT_SUCCESS;
            } else {
                tx.setWriteType(writeType);
                tx.setValue(part);
                written = gatt.writeCharacteristic(tx);
            }
            if (!written) throw new IllegalStateException("writeCharacteristic 被拒绝 offset=" + off);
            long deadline = System.currentTimeMillis() + 1500;
            while (lastWriteStatus == -1 && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
            if (lastWriteStatus != -1 && lastWriteStatus != BluetoothGatt.GATT_SUCCESS) {
                throw new IllegalStateException("写失败 status=" + lastWriteStatus + " offset=" + off);
            }
            listener.onLog("写 offset=" + off + " n=" + n + " status=" + lastWriteStatus);
            Thread.sleep(10);
        }
    }

    /** Poll the next inbound notification. */
    public byte[] poll(long timeoutMs) throws InterruptedException {
        return inbound.poll(timeoutMs, TimeUnit.MILLISECONDS);
    }

    public void drain() { inbound.clear(); }

    @SuppressLint("MissingPermission")
    public void close() {
        if (gatt != null) {
            gatt.close();
            gatt = null;
        }
        notifyReady = false;
    }
}
