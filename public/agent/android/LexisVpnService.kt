package lexis

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import org.json.JSONArray
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * Test VpnService that frames TUN packets as uint16be length || packet to
 * 127.0.0.1:17891. The agent is expected to stay in an external process
 * (Termux/Node) unless agentInVpnProcess is explicitly true.
 *
 * protect() is applied to this process's own bridge socket before connect.
 * Excluding com.termux is a capture-list option only, never a protect substitute.
 * This source is the unsigned test-APK path's service; it is not evidence of a
 * signed, installable, or device-verified product.
 */
class LexisVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var bridge: Socket? = null
    @Volatile private var running = false
    @Volatile private var ready = false
    @Volatile private var failReason: String? = null
    private val workers = mutableListOf<Thread>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // ACTION_STOP must be honored even when a session is already running.
        // A running-prefix return would swallow the stop command and leave ready set.
        if (intent?.action == ACTION_STOP) {
            shutdown("stop")
            stopSelf()
            return START_NOT_STICKY
        }
        if (running) return START_STICKY
        val session = loadSession(intent)
        val capture = parseCapture(session, intent)
        if (!capture.ok) {
            failReason = capture.reasons.joinToString("; ")
            ready = false
            stopSelf()
            return START_NOT_STICKY
        }
        if (!startForegroundNotification()) {
            failReason = "foreground service failed"
            ready = false
            stopSelf()
            return START_NOT_STICKY
        }
        val builder = Builder()
            .setSession("词隙")
            .setMtu(session.optInt("mtu", 1500).takeIf { it in 576..65535 } ?: 1500)
            .addAddress(session.optString("address", "10.7.0.2").substringBefore("/"), 32)
            .addDnsServer(session.optString("dns", "1.1.1.1"))
            .addRoute("0.0.0.0", 0)
        for (pkg in capture.builder.disallowedApplications) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                failReason = "capturePackages not installed, refusing rather than skipping or switching to all: $pkg"
                ready = false
                stopSelf()
                return START_NOT_STICKY
            }
        }
        for (pkg in capture.builder.allowedApplications) {
            try {
                builder.addAllowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                failReason = "capturePackages not installed, refusing rather than skipping or switching to all: $pkg"
                ready = false
                stopSelf()
                return START_NOT_STICKY
            }
        }
        if (Build.VERSION.SDK_INT >= 33) {
            val routes = jsonStringList(session.optJSONArray("excludeRoutes")).ifEmpty {
                intent?.getStringArrayExtra("excludeRoutes")?.toList().orEmpty()
            }
            for (item in routes) {
                val parts = item.split("/")
                try {
                    builder.excludeRoute(IpPrefix(InetAddress.getByName(parts[0]), parts.getOrNull(1)?.toInt() ?: 32))
                } catch (_: Exception) {
                    failReason = "excludeRoutes entry is not usable: $item"
                    ready = false
                    stopSelf()
                    return START_NOT_STICKY
                }
            }
        }
        val iface = try {
            builder.establish()
        } catch (err: Exception) {
            failReason = "Builder.establish failed: ${err.message}"
            null
        }
        if (iface == null) {
            if (failReason == null) failReason = "Builder.establish failed"
            ready = false
            stopSelf()
            return START_NOT_STICKY
        }
        tun = iface
        running = true
        val worker = thread(name = "lexis-vpn", start = false) { pump(iface) }
        workers.add(worker)
        worker.start()
        return START_STICKY
    }

    override fun onRevoke() {
        shutdown("VPN revoked")
        stopSelf()
    }

    override fun onDestroy() {
        shutdown(failReason ?: "service destroyed")
        super.onDestroy()
    }

    private fun startForegroundNotification(): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= 26) {
                val mgr = getSystemService(NotificationManager::class.java)
                mgr.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "词隙", NotificationManager.IMPORTANCE_LOW)
                )
            }
            val notification = if (Build.VERSION.SDK_INT >= 26) {
                Notification.Builder(this, CHANNEL_ID)
                    .setContentTitle("词隙")
                    .setContentText("VPN 会话正在准备")
                    .setSmallIcon(android.R.drawable.stat_sys_upload)
                    .build()
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(this)
                    .setContentTitle("词隙")
                    .setContentText("VPN 会话正在准备")
                    .setSmallIcon(android.R.drawable.stat_sys_upload)
                    .build()
            }
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notification)
            }
            true
        } catch (err: Exception) {
            failReason = "foreground service failed: ${err.message}"
            false
        }
    }

    private fun pump(iface: ParcelFileDescriptor) {
        val input = ParcelFileDescriptor.AutoCloseInputStream(iface)
        val output = ParcelFileDescriptor.AutoCloseOutputStream(iface)
        val socket = Socket()
        bridge = socket
        if (!protect(socket)) {
            shutdown("protect failed for packet-bridge socket")
            return
        }
        try {
            socket.connect(InetSocketAddress("127.0.0.1", 17891), 4000)
        } catch (err: Exception) {
            shutdown("packet-bridge connect failed: ${err.message}")
            return
        }
        val remoteIn = DataInputStream(socket.getInputStream())
        val remoteOut = DataOutputStream(socket.getOutputStream())
        ready = true
        val back = thread(name = "lexis-vpn-back") {
            val buf = ByteArray(65535)
            try {
                while (running) {
                    val size = remoteIn.readUnsignedShort()
                    if (size <= 0 || size > buf.size) {
                        if (failReason == null) failReason = "packet-bridge illegal frame length"
                        break
                    }
                    remoteIn.readFully(buf, 0, size)
                    output.write(buf, 0, size)
                }
            } catch (_: Exception) {
                if (failReason == null) failReason = "packet-bridge reverse read failed"
            } finally {
                // Reverse EOF/error/illegal frame must share the same cleanup as
                // the forward pump: invalidate ready and close tun/bridge without
                // waiting for the other direction to notice.
                shutdown(failReason ?: "packet-bridge reverse disconnected")
            }
        }
        workers.add(back)
        val packet = ByteArray(65535)
        try {
            while (running) {
                val n = input.read(packet)
                if (n <= 0) break
                remoteOut.writeShort(n)
                remoteOut.write(packet, 0, n)
                remoteOut.flush()
            }
        } catch (_: Exception) {
            /* closed */
        }
        shutdown(failReason ?: "packet bridge disconnected")
    }

    @Synchronized
    private fun shutdown(reason: String) {
        if (!running && tun == null && bridge == null) {
            ready = false
            failReason = reason
            return
        }
        running = false
        ready = false
        failReason = reason
        try { bridge?.close() } catch (_: Exception) {}
        bridge = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        val live = workers.toList()
        workers.clear()
        for (t in live) {
            if (t != Thread.currentThread()) {
                try { t.interrupt() } catch (_: Exception) {}
            }
        }
    }

    private fun loadSession(intent: Intent?): JSONObject {
        val direct = intent?.getStringExtra("sessionJson")
        if (!direct.isNullOrBlank()) return JSONObject(direct)
        val candidates = listOf(
            intent?.getStringExtra("sessionPath"),
            File(filesDir, "vpn-session.json").absolutePath,
            "/data/data/com.termux/files/home/.lexis/vpn-session.json"
        )
        for (path in candidates) {
            if (path.isNullOrBlank()) continue
            val file = File(path)
            if (file.isFile) return JSONObject(file.readText())
        }
        val obj = JSONObject()
        obj.put("mtu", intent?.getIntExtra("mtu", 1500) ?: 1500)
        obj.put("address", intent?.getStringExtra("address") ?: "10.7.0.2/32")
        obj.put("dns", intent?.getStringExtra("dns") ?: "1.1.1.1")
        val excluded = intent?.getStringArrayExtra("disallowedApps")
        if (excluded != null) obj.put("disallowedApps", JSONArray(excluded.toList()))
        val allowed = intent?.getStringArrayExtra("allowedApps")
        if (allowed != null) obj.put("allowedApps", JSONArray(allowed.toList()))
        intent?.getStringExtra("capture")?.let { obj.put("capture", it) }
        return obj
    }

    private fun parseCapture(session: JSONObject, intent: Intent?): LexisCaptureConfig.Decision {
        val mode = session.optString("capture").ifBlank { intent?.getStringExtra("capture") ?: "" }
        val capturePackages = jsonStringList(session.optJSONArray("capturePackages")).ifEmpty {
            jsonStringList(session.optJSONArray("disallowedApps")).ifEmpty {
                jsonStringList(session.optJSONArray("allowedApps")).ifEmpty {
                    intent?.getStringArrayExtra("capturePackages")?.toList()
                        ?: intent?.getStringArrayExtra("disallowedApps")?.toList()
                        ?: intent?.getStringArrayExtra("allowedApps")?.toList()
                        ?: emptyList()
                }
            }
        }
        val rules = mutableListOf<LexisCaptureConfig.PackageRule>()
        val arr = session.optJSONArray("packageRules") ?: session.optJSONArray("packages")
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val row = arr.optJSONObject(i) ?: continue
                rules.add(LexisCaptureConfig.PackageRule(row.optString("name"), row.optString("action")))
            }
        }
        val agentIn = session.optBoolean("agentInVpnProcess", false) ||
            session.optJSONObject("topology")?.optBoolean("agentInVpnProcess") == true
        val agentPkg = session.optJSONObject("topology")?.optString("agentPackage")
            ?: session.optString("agentPackage")
        val installed = try {
            packageManager.getInstalledPackages(0).map { it.packageName }.toSet()
        } catch (_: Exception) {
            null
        }
        return LexisCaptureConfig.evaluate(mode, capturePackages, rules, agentIn, agentPkg, installed)
    }

    private fun jsonStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        val out = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val s = arr.optString(i)
            if (s.isNotBlank()) out.add(s)
        }
        return out
    }

    companion object {
        const val ACTION_START = "lexis.action.START"
        const val ACTION_STOP = "lexis.action.STOP"
        const val CHANNEL_ID = "lexis-vpn"
        const val NOTIF_ID = 17
    }
}
