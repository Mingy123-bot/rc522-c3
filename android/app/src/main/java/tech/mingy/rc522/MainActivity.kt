package tech.mingy.rc522

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.UUID

// Nordic UART Service — the firmware exposes exactly these.
val SVC: UUID = UUID.fromString("6e400001-b5a3-f393-e0a9-e50e24dcca9e")
val RX: UUID = UUID.fromString("6e400002-b5a3-f393-e0a9-e50e24dcca9e")
val TX: UUID = UUID.fromString("6e400003-b5a3-f393-e0a9-e50e24dcca9e")
val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

/** BLE link to the rc522-c3: scan, connect, 20-byte chunked writes, notify log. */
@SuppressLint("MissingPermission")
class Link(private val ctx: Context) {
    private val main = Handler(Looper.getMainLooper())
    private val adapter = (ctx.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    val status = mutableStateOf(if (adapter == null) "no Bluetooth LE" else "idle")
    val ready = mutableStateOf(false)
    val log = mutableStateOf("")
    val devices = mutableStateListOf<Pair<String, String>>()   // name to address

    private var gatt: BluetoothGatt? = null
    private var rxChr: BluetoothGattCharacteristic? = null
    private var txChr: BluetoothGattCharacteristic? = null
    private val q = ArrayDeque<ByteArray>()
    private var writing = false
    private var scanning = false

    private fun ui(block: () -> Unit) = main.post(block)

    fun append(s: String) = ui { log.value = (log.value + s).takeLast(100_000) }

    private val scanCb = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val name = result.scanRecord?.deviceName ?: result.device.name ?: return
            val d = name to result.device.address
            ui { if (devices.none { it.second == d.second }) devices.add(d) }
        }

        override fun onScanFailed(errorCode: Int) {
            scanning = false
            ui { status.value = "scan failed ($errorCode)" }
        }
    }

    fun scan() {
        val ad = adapter ?: return
        if (!ad.isEnabled) {
            ctx.startActivity(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
            ui { status.value = "enable Bluetooth, then Scan again" }
            return
        }
        stopScan()
        ui {
            devices.clear()
            status.value = "scanning…"
        }
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SVC)).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        scanning = true
        ad.bluetoothLeScanner?.startScan(listOf(filter), settings, scanCb)
        main.postDelayed({ stopScan() }, 15000)
    }

    fun stopScan() {
        if (!scanning) return
        scanning = false
        adapter?.bluetoothLeScanner?.stopScan(scanCb)
    }

    fun connect(address: String) {
        val dev = adapter?.getRemoteDevice(address) ?: return
        stopScan()
        ui { status.value = "connecting…" }
        gatt = dev.connectGatt(ctx, false, gattCb, BluetoothDevice.TRANSPORT_LE)
    }

    fun disconnect() {
        gatt?.let { it.disconnect(); it.close() }
        gatt = null
        rxChr = null
        txChr = null
        ui { ready.value = false; status.value = "idle" }
    }

    fun close() = disconnect()

    /** Send one command line; long lines are split to 20-byte writes. */
    fun send(cmd: String) {
        val text = cmd.trim()
        if (text.isEmpty() || gatt == null || rxChr == null) return
        append("\n> $text\n")
        val bytes = (text + "\n").toByteArray()
        synchronized(q) {
            var i = 0
            while (i < bytes.size) {
                val n = minOf(20, bytes.size - i)
                q.add(bytes.copyOfRange(i, i + n))
                i += n
            }
            pump()
        }
    }

    // caller holds q lock
    private fun pump() {
        val g = gatt ?: return
        val rx = rxChr ?: return
        if (writing || q.isEmpty()) return
        writing = true
        rx.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        rx.value = q.removeFirst()
        if (!g.writeCharacteristic(rx)) {
            writing = false
            ui { status.value = "write rejected" }
        }
    }

    private val gattCb = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, st: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                ui { status.value = "discovering…" }
                g.discoverServices()
            } else {
                ui { ready.value = false; status.value = "disconnected" }
                g.close()
                if (gatt === g) { gatt = null; rxChr = null; txChr = null }
            }
        }

        override fun onServicesDiscovered(g: BluetoothGatt, st: Int) {
            val svc = g.getService(SVC)
            val rx = svc?.getCharacteristic(RX)
            val tx = svc?.getCharacteristic(TX)
            if (rx == null || tx == null) {
                ui { status.value = "rc522 service not found" }
                g.disconnect()
                return
            }
            rxChr = rx
            txChr = tx
            g.setCharacteristicNotification(tx, true)
            val cccd = tx.getDescriptor(CCCD)
            if (cccd == null) {
                ui { status.value = "no notify descriptor" }
                return
            }
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            g.writeDescriptor(cccd)
            ui { status.value = "connected" }
        }

        override fun onDescriptorWrite(g: BluetoothGatt, d: BluetoothGattDescriptor, st: Int) {
            ui {
                ready.value = st == BluetoothGatt.GATT_SUCCESS
                status.value = if (st == BluetoothGatt.GATT_SUCCESS) "ready" else "notify enable failed ($st)"
            }
            // bigger ATT MTU = a dump line per notification instead of 12
            if (st == BluetoothGatt.GATT_SUCCESS) g.requestMtu(247)
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, st: Int) {
            if (st == BluetoothGatt.GATT_SUCCESS) ui { status.value = "ready · ${mtu}B mtu" }
        }

        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
            append(String(c.value ?: ByteArray(0), Charsets.UTF_8))
        }

        override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, st: Int) {
            synchronized(q) {
                writing = false
                pump()
            }
        }
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(Modifier.fillMaxSize()) { App() }
            }
        }
    }
}

private val PERMS =
    if (Build.VERSION.SDK_INT >= 31) arrayOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT)
    else arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)

@Composable
fun App() {
    val ctx = LocalContext.current
    val link = remember { Link(ctx) }
    var cmd by remember { mutableStateOf("") }
    var granted by remember {
        mutableStateOf(PERMS.all { ctx.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED })
    }

    DisposableEffect(Unit) { onDispose { link.close() } }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { res ->
        granted = res.values.all { it }
        if (granted) link.scan() else link.status.value = "permission denied"
    }

    val scroll = rememberScrollState()

    LaunchedEffect(link.log.value) { scroll.scrollTo(scroll.maxValue) }

    Column(Modifier.fillMaxSize().padding(12.dp)) {
        Text("rc522-c3", fontWeight = FontWeight.Bold, fontSize = 18.sp)
        Text(link.status.value, fontSize = 13.sp)

        Row(Modifier.padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = {
                if (granted) link.scan() else permLauncher.launch(PERMS)
            }) { Text("Scan") }
            OutlinedButton(onClick = { link.disconnect() }) { Text("Disconnect") }
        }

        if (link.devices.isNotEmpty() && !link.ready.value) {
            link.devices.forEach { (name, addr) ->
                TextButton(onClick = { link.connect(addr) }) { Text("$name  $addr") }
            }
        }

        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            listOf("dump", "H", "read ", "write ", "setuid ", "readp ", "writep ", "key FFFFFFFFFFFF").forEach { p ->
                TextButton(onClick = { if (p.endsWith(" ")) cmd = p else link.send(p) }) { Text(p.trim()) }
            }
        }

        Row(Modifier.padding(vertical = 6.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = cmd,
                onValueChange = { cmd = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                label = { Text("command") },
            )
            Button(onClick = { link.send(cmd) }) { Text("Send") }
        }

        Text(
            text = link.log.value,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            modifier = Modifier.weight(1f).fillMaxWidth().verticalScroll(scroll),
        )
    }
}
