// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.amnezia.awg.Application
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.GoBackend as Native
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

/** Service owns the TUN, physical gate and core lifetime; Activity owns none of them. */
class ProxyVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private val destroyed = CompletableDeferred<Unit>()
    private var tun: ParcelFileDescriptor? = null
    private var gate: ProxySocketGate? = null
    private var started = false
    override fun onCreate() {
        super.onCreate(); instance = this
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) manager.createNotificationChannel(NotificationChannel("r013-proxy", "VPN013", NotificationManager.IMPORTANCE_LOW))
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "r013-proxy") else Notification.Builder(this)
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        builder.setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("VPN013")
            .setContentText("VPN-служба работает · управление в приложении").setOngoing(true)
        launch?.let { builder.setContentIntent(PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)) }
        if (Build.VERSION.SDK_INT >= 34) startForeground(1302, builder.build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        else startForeground(1302, builder.build())
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val token = intent?.getLongExtra("epoch", -1) ?: -1
        if (token != revision.get()) {
            if (requestedId == null && activeId == null) stopSelfResult(startId)
            return START_NOT_STICKY
        }
        val id = intent?.getStringExtra("profile")
        scope.launch {
            lock.withLock {
                var stage = "Подготовка VPN"
                try {
                    stopNative()
                    if (id == null || token != revision.get()) { activeId = null; stopSelf(); return@withLock }
                    val manager = Application.getTunnelManager()
                    Application.getBackend() // Load the single native archive before its ABI is used.
                    for (tunnel in manager.getTunnels().toList()) if (tunnel.state == Tunnel.State.UP) tunnel.setStateAsync(Tunnel.State.DOWN)
                    stage = "Чтение сохранённых профилей"
                    val store = ProxyRegistry(ProfileRegistry.get(this@ProxyVpnService).vault)
                    val record = ProxyProfile.Section.values().flatMap { store.list(it) }.single { it.id == id }
                    stage = "Выбор физической сети"
                    val captured = ProxySocketGate.capture(this@ProxyVpnService); gate = captured
                    val chosen = if (record.profile.members.isEmpty()) record.profile else {
                        var fastest: ProxyProfile? = null
                        var fastestTime = Long.MAX_VALUE
                        // Three protected core instances at once bounds memory and lets every candidate compete.
                        for (batch in record.profile.members.chunked(3)) {
                            check(token == revision.get() && captured.current()) { "Подключение отменено" }
                            val results = coroutineScope { batch.map { leaf ->
                                async(Dispatchers.IO) { leaf to measureLeaf(leaf,captured) }
                            }.awaitAll() }
                            for ((leaf, ms) in results) if (ms != null && ms < fastestTime) {
                                fastest = leaf
                                fastestTime = ms
                            }
                        }
                        fastest ?: error("Ни один профиль группы не передал данные")
                    }
                    stage = "Разрешение адреса"
                    val address = captured.resolve(chosen.host)
                    val additional = ProxyXHTTPOptions.additionalHosts(chosen).associateWith { captured.resolve(it) }
                    check(token == revision.get()) { "Подключение отменено" }
                    val ticket = Native.r013PrimaryBegin(); check(ticket != 0L) { "Прежнее подключение ещё завершается" }
                    try {
                        val vault = ProfileRegistry.get(this@ProxyVpnService).vault
                        val service = ServiceRoutingStore.activePlan(vault.read(), ApplicationRoutingStore.reference(record.profile.section.name, id), this@ProxyVpnService)
                        stage = "Подготовка маршрутов"
                        val builder = Builder().setSession("VPN013").setMtu(1280)
                            .addAddress("10.13.0.2", 32).addAddress("fd13::2", 128)
                            .addRoute("::", 0).addDnsServer("1.1.1.1")
                            .setBlocking(false).apply { setUnderlyingNetworks(arrayOf(captured.network)) }
                        ProxyRouting.applyServiceRoutes(builder, service)
                        ProxyRouting.apply(this@ProxyVpnService, builder, ProxyRouting.effective(vault, record.profile.section.name, id), service)
                        stage = "Создание интерфейса VPN"
                        val descriptor = builder.establish()
                            ?: error("Не удалось создать VPN")
                        tun = descriptor
                        check(token == revision.get() && captured.current()) { "Сеть изменилась" }
                        stage = "Подготовка протокола"
                        val result = Native.r013ProxyStart(ticket, ProxyConfiguration.tunnel(chosen,address,additional),descriptor.fd,captured)
                        if (result != 0) {
                            stage = when (result) {
                                -2 -> "Проверка параметров протокола"
                                -3 -> "Инициализация протокола"
                                -4 -> "Запуск протокола"
                                else -> "Открытие туннеля"
                            }
                            error("Подключение не запущено")
                        }
                        started = true; activeOwner = this@ProxyVpnService; activeMember = chosen.name; activeId = id; lastError = null; requestedId = null
                    } finally { Native.r013PrimaryEnd(ticket) }
                } catch (_: Exception) {
                    stopNative(); activeId = null; requestedId = null; lastError = "Подключение не удалось ($stage). Проверьте конфигурацию и доступность сети."; stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }
    private fun stopNative() {
        gate?.close()
        if (started) {
            val ticket = Native.r013PrimaryBegin(); check(ticket != 0L) { "Прежнее подключение ещё завершается" }
            try { check(Native.r013ProxyStop(ticket) == 0); started = false }
            finally { Native.r013PrimaryEnd(ticket) }
        }
        tun?.close(); tun = null; gate = null
        if (activeOwner === this) { activeId = null; activeMember = null; activeOwner = null }
    }
    override fun onRevoke() { if (prepare(this) != null) UnifiedAutoCoordinator.revoke(); revision.incrementAndGet(); scope.launch { lock.withLock { stopNative(); stopSelf() } }; super.onRevoke() }
    override fun onDestroy() {
        if (instance === this) revision.incrementAndGet()
        scope.launch {
            try { lock.withLock { stopNative(); if (instance === this@ProxyVpnService) instance = null } }
            finally { destroyed.complete(Unit); scope.cancel() }
        }
        super.onDestroy()
    }
    companion object {
        @Volatile private var instance: ProxyVpnService? = null
        @Volatile private var activeOwner: ProxyVpnService? = null
        @Volatile var activeId: String? = null; private set
        @Volatile var activeMember: String? = null; private set
        @Volatile var requestedId: String? = null; private set
        @Volatile var lastError: String? = null; private set
        private val revision = AtomicLong()
        fun start(context: Context, id: String) {
            require(VpnService.prepare(context) == null)
            requestedId = id; lastError = null
            val intent = Intent(context, ProxyVpnService::class.java).putExtra("profile", id).putExtra("epoch", revision.incrementAndGet())
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent) else context.startService(intent)
        }
        suspend fun stopAndWait() = withContext(Dispatchers.IO) {
            revision.incrementAndGet()
            requestedId = null
            instance?.let { service ->
                service.lock.withLock { service.stopNative(); service.stopSelf() }
                // stopSelf schedules onDestroy on the main thread. Starting
                // again before it completes lets the old service cancel the
                // new command's revision or clear its published active state.
                check(withTimeoutOrNull(10_000) { service.destroyed.await(); true } == true) {
                    "Прежний VPN ещё завершается"
                }
            }
        }
        fun trafficRevision(): Long = revision.get()
        fun statistics(): JSONObject? = try { if (activeId == null) null else Native.r013ProxyStats()?.let(::JSONObject) } catch (_: Exception) { null }
        suspend fun measure(profile: ProxyProfile): Long? = withContext(Dispatchers.IO) {
            val captured = instance?.gate ?: return@withContext null
            if(profile.members.isNotEmpty()) return@withContext null
            measureLeaf(profile,captured)
        }
        private fun measureLeaf(profile: ProxyProfile,captured: ProxySocketGate): Long? =
            try {
                val address = captured.resolve(profile.host)
                val additional = ProxyXHTTPOptions.additionalHosts(profile).associateWith { captured.resolve(it) }
                val result = Native.r013ProxyProbe(ProxyConfiguration.probe(profile, address, additional), captured)
                if (result >= 0 && captured.current()) result else null
            } catch (_: Exception) { null }
    }
}
