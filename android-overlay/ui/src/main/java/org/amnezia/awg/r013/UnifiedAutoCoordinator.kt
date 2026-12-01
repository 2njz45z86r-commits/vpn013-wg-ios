// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import android.content.Context
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.amnezia.awg.Application
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Tunnel
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicLong

/** One process owner survives Activity recreation and cancels late connection results. */
object UnifiedAutoCoordinator {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private val epoch = AtomicLong()
    private var worker: Job? = null
    private var comparison: Job? = null
    @Volatile var busy = false; private set
    @Volatile var confirmedAt: Long? = null; private set
    @Volatile var status: String? = null; private set
    data class Candidate(val section: String, val id: String)

    fun connect(context: Context, selected: Candidate, measuredChoice: Boolean = false) {
        val owner = context.applicationContext
        GoBackend.setRevokedCallback { revoke() }
        val generation = epoch.incrementAndGet()
        val previous = worker
        previous?.cancel()
        comparison?.cancel()
        worker = scope.launch {
            previous?.join()
            lock.withLock {
                busy = true; confirmedAt = null
                try {
                    val registry = ProfileRegistry.get(owner)
                    val localGroup = selected.section != "AMNEZIAWG" && ProxyRegistry(registry.vault)
                        .list(ProxyProfile.Section.valueOf(selected.section)).find { it.id == selected.id }?.profile?.members?.isNotEmpty() == true
                    var backoff = 15_000L
                    do {
                    val order = candidates(registry, selected)
                    for (candidate in order) {
                        var failures = 0
                        if (android.net.VpnService.prepare(owner) != null) { revoke(); return@withLock }
                        if (!isActive || generation != epoch.get()) break
                        if (candidate != selected && !registry.automaticEnabled()) break
                        status = "Подключаем ${label(candidate.section)}…"
                        if (!start(owner, candidate, generation)) continue
                        // establish() and Android publishing the active VPN Network are separate events.
                        val connectivity = owner.getSystemService(android.net.ConnectivityManager::class.java)
                        val published = withTimeoutOrNull(15_000L) {
                            while (connectivity.getNetworkCapabilities(connectivity.activeNetwork)
                                    ?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) != true) delay(100)
                            true
                        } == true
                        if (!published) { stopEngines(); continue }
                        var connected = false
                        repeat(2) { attempt ->
                            if (!connected && isActive && generation == epoch.get()) {
                                if (attempt > 0) delay(1_000)
                                connected = healthy(owner,candidate)
                            }
                        }
                        if (!isActive || generation != epoch.get()) break
                        if (!connected) { stopEngines(); continue }
                        confirmedAt = System.currentTimeMillis(); busy = false; status = "Передача данных подтверждена"
                        (Application.getBackend() as GoBackend).setAutomaticEnabled(registry.automaticEnabled())
                        backoff = 15_000L
                        val mode = if (candidate.section == "AMNEZIAWG") null else ProxyRegistry(registry.vault).list(ProxyProfile.Section.valueOf(candidate.section)).find { it.id==candidate.id }?.profile?.autoMode
                        if (candidate.section != "AMNEZIAWG" && mode.isNullOrEmpty()) comparison = scope.launch {
                            if (measuredChoice) delay(300_000)
                            while (isActive && generation == epoch.get()) {
                                if (registry.automaticEnabled()) {
                                    val store = ProxyRegistry(registry.vault)
                                    val section = ProxyProfile.Section.valueOf(candidate.section)
                                    val policy = registry.vault.read()
                                    val currentPolicy = ApplicationRoutingStore.candidateKey(policy, candidate.section, candidate.id, owner.packageName)
                                    val base = store.list(section)
                                    val currentProtocol = base.find { it.id == candidate.id }?.profile?.protocol
                                    val records = base.filter { it.profile.members.isEmpty() && it.profile.protocol == currentProtocol &&
                                        ApplicationRoutingStore.candidateKey(policy, section.name, it.id, owner.packageName) == currentPolicy
                                    }.take(30)
                                    val current = records.singleOrNull { it.id == candidate.id }
                                    if (current != null) {
                                        val baseline = ProxyVpnService.measure(current.profile)
                                        var bestId = candidate.id; var best = baseline
                                        for (record in records.filter { it.id != candidate.id }) {
                                            if (!isActive || generation != epoch.get() || !registry.automaticEnabled()) break
                                            val measured = ProxyVpnService.measure(record.profile) ?: continue
                                            if (best == null || measured < best) { best = measured; bestId = record.id }
                                        }
                                        if (isActive && generation == epoch.get() && bestId != candidate.id && best != null &&
                                            (baseline == null || (!measuredChoice && baseline > best) || (baseline - best >= 30 && best * 5 <= baseline * 4))) {
                                            connect(owner, Candidate(candidate.section, bestId), true); return@launch
                                        }
                                    }
                                }
                                delay(300_000)
                            }
                        }
                        while (isActive && generation == epoch.get()) {
                            delay(15_000)
                            if (android.net.VpnService.prepare(owner)!=null) { revoke(); return@withLock }
                            if (!registry.automaticEnabled() && mode.isNullOrEmpty()) { failures = 0; continue }
                            if (healthy(owner,candidate)) { failures = 0; confirmedAt = System.currentTimeMillis() }
                            else failures++
                            if (failures >= 2) { busy = true; confirmedAt = null; break }
                        }
                        comparison?.cancelAndJoin(); comparison = null
                        // Release a dead TUN before trying the next route, including AWG.
                        if (failures >= 2 && generation==epoch.get()) stopEngines()
                    }
                    if (!isActive || generation!=epoch.get() || (!registry.automaticEnabled() && !localGroup)) break
                    busy=false; confirmedAt=null; status="Подключения недоступны. Повторяем проверку…"
                    delay(backoff)
                    backoff=(backoff*2).coerceAtMost(120_000L)
                    } while (isActive && generation==epoch.get() && (registry.automaticEnabled() || localGroup))
                    if (generation == epoch.get() && isActive) {
                        stopEngines(); status = "Доступные подключения не ответили. Проверьте сеть и срок доступа."
                    }
                } catch (_: CancellationException) { throw CancellationException() }
                catch (_: Exception) {
                    if (generation == epoch.get()) withContext(NonCancellable) { stopEngines() }
                    status = "Не удалось подключиться. Конфигурации сохранены."
                }
                finally { if (generation == epoch.get()) busy = false }
            }
        }
    }
    private fun candidates(registry: ProfileRegistry, selected: Candidate): List<Candidate> {
        val proxy = ProxyRegistry(registry.vault)
        val all = mutableListOf<Candidate>()
        val awg = registry.vault.read().getJSONObject("profiles")
        awg.keys().asSequence().map { awg.getJSONObject(it) }.filter { !it.has("members") }
            .take(30).forEach { all.add(Candidate("AMNEZIAWG", it.getString("name"))) }
        ProxyProfile.Section.values().forEach { section -> proxy.list(section).take(30).forEach { all.add(Candidate(section.name, it.id)) } }
        val policy = registry.vault.read()
        val selectedPolicy = ApplicationRoutingStore.candidateKey(policy, selected.section, selected.id, Application.get().packageName)
        // Try the other engine promptly when the current transport is blackholed.
        val nextEngine=all.firstOrNull { (it.section == "AMNEZIAWG") != (selected.section == "AMNEZIAWG") &&
            ApplicationRoutingStore.candidateKey(policy,it.section,it.id,Application.get().packageName)==selectedPolicy }
        return (listOfNotNull(selected,nextEngine) + all.filter { it.section == selected.section && it != selected } + all.filter { it.section != selected.section })
            .distinct().filter {
                ApplicationRoutingStore.candidateKey(policy, it.section, it.id, Application.get().packageName) == selectedPolicy
            }.take(120)
    }
    private suspend fun start(context: Context, candidate: Candidate, generation: Long): Boolean = try {
        stopEngines()
        if (generation != epoch.get()) false else if (candidate.section == "AMNEZIAWG") {
            val manager = Application.getTunnelManager()
            val tunnel = manager.getTunnels().single { it.name == candidate.id }
            (Application.getBackend() as GoBackend).setAutomaticEnabled(ProfileRegistry.get(context).automaticEnabled())
            tunnel.setStateAsync(Tunnel.State.UP); true
        } else {
            ProxyVpnService.start(context, candidate.id)
            val current = ProxyRegistry(ProfileRegistry.get(context).vault).list(ProxyProfile.Section.valueOf(candidate.section)).find { it.id == candidate.id }
            val groupsOfThree = ((current?.profile?.members?.size ?: 0) + 2) / 3
            withTimeoutOrNull(65_000L + groupsOfThree * 20_000L) {
                while (ProxyVpnService.activeId != candidate.id) {
                    if (ProxyVpnService.lastError != null || generation != epoch.get()) error("Connection stopped")
                    delay(50)
                }
                true
            } ?: false
        }
    } catch (_: CancellationException) { throw CancellationException() } catch (_: Exception) { false }

    private suspend fun stopEngines() {
        ProxyVpnService.stopAndWait()
        for (tunnel in Application.getTunnelManager().getTunnels().toList()) if (tunnel.state == Tunnel.State.UP) tunnel.setStateAsync(Tunnel.State.DOWN)
    }
    suspend fun stop() {
        epoch.incrementAndGet(); comparison?.cancelAndJoin(); comparison = null
        val previous = worker; worker = null; previous?.cancelAndJoin()
        lock.withLock { withContext(NonCancellable + Dispatchers.IO) { stopEngines() }; busy = false; confirmedAt = null; status = null }
    }
    fun revoke() {
        epoch.incrementAndGet()
        worker?.cancel(); comparison?.cancel()
        busy=false;confirmedAt=null;status=null
    }
    private suspend fun healthy(context: Context, candidate: Candidate): Boolean {
        suspend fun ownsTunnel() = if (candidate.section == "AMNEZIAWG") {
            Application.getTunnelManager().getTunnels().any { it.name == candidate.id && it.state == Tunnel.State.UP }
        } else ProxyVpnService.activeId == candidate.id
        val manager = context.getSystemService(android.net.ConnectivityManager::class.java)
        val network = manager.activeNetwork ?: return false
        fun systemHasTunnel() = manager.activeNetwork == network &&
            manager.getNetworkCapabilities(network)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
        if (!ownsTunnel() || !systemHasTunnel()) return false
        val deadline = android.os.SystemClock.elapsedRealtime() + 18_000
        for (target in listOf("https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204")) {
            val remaining = deadline - android.os.SystemClock.elapsedRealtime()
            if (remaining <= 0 || !systemHasTunnel() || !ownsTunnel()) return false
            var request: HttpURLConnection? = null
            try {
                request = network.openConnection(URL(target),java.net.Proxy.NO_PROXY) as HttpURLConnection
                val timeout = (remaining / 2).coerceIn(1,4_500).toInt()
                request.connectTimeout = timeout
                request.readTimeout = timeout
                request.instanceFollowRedirects = false
                request.useCaches = false
                request.setRequestProperty("Cache-Control", "no-store")
                if (request.responseCode == 204 && systemHasTunnel() && ownsTunnel()) return true
            } catch (_: java.io.IOException) { /* Try the independent HTTPS endpoint in this round. */ }
            finally { request?.disconnect() }
        }
        return false
    }
    fun label(section: String): String = when(section) { "HAPP", "INCY" -> "VLESS"; "BLACKTEMPLE" -> "BlackTemple"; else -> "AmneziaWG" }
}
