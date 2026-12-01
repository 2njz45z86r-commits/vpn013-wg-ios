// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.amnezia.awg.Application
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom

@RunWith(AndroidJUnit4::class)
class R013PanelTuicRuntimeTest {
    @Test fun panelTuicV5NativeAndQuicEchoAcrossAndroidTun() = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        require(context.packageName == "com.vpn013.awg.debug")
        val dir = File(context.getExternalFilesDir(null), "review")
        val paths = JSONObject(File(dir, "tuic-panel-fixture.json").readText())
        val ca = File(context.cacheDir, "tuic-fixture.pem")
        ca.writeText(paths.getString("ca"))
        // The isolated TUIC fixture build trusts this generated test certificate only.
        // Both normal packages use the system trust store.
        val activity = instrumentation.startActivitySync(Intent(context, R013HomeActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val registry = ProfileRegistry.get(context)
        val saved = ProxyRegistry(registry.vault)
        val added = mutableListOf<String>()
        val networkManager = context.getSystemService(ConnectivityManager::class.java)
        val random = SecureRandom()
        try {
            Application.getTunnelManager().getTunnels()
            UnifiedAutoCoordinator.stop()
            for (mode in listOf("native", "quic")) {
                val raw = paths.getJSONObject("profiles").getString(mode)
                val id = saved.importText(ProxyProfile.Section.INCY, raw).single()
                added += id
                ProxyRouting.save(registry.vault, id, ProxyRouting.Rules(russianDirect = false))
                ProxyVpnService.start(context, id)
                val end = android.os.SystemClock.elapsedRealtime() + 55_000
                while (android.os.SystemClock.elapsedRealtime() < end && (ProxyVpnService.activeId != id ||
                        networkManager.getNetworkCapabilities(networkManager.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true)) {
                    delay(100)
                }
                assertEquals(mode, id, ProxyVpnService.activeId)
                val network = requireNotNull(networkManager.activeNetwork)
                val target = InetSocketAddress(InetAddress.getByName("198.18.0.1"), 55331)
                network.socketFactory.createSocket().use { socket ->
                    socket.connect(target, 10_000)
                    socket.soTimeout = 12_000
                    val input = ByteArray(512).also(random::nextBytes)
                    socket.getOutputStream().write(input)
                    assertArrayEquals("TCP $mode", input, socket.getInputStream().readNBytes(input.size))
                }
                DatagramSocket(null).use { socket ->
                    network.bindSocket(socket)
                    socket.soTimeout = 12_000
                    socket.connect(target)
                    val input = ByteArray(1250).also(random::nextBytes)
                    socket.send(DatagramPacket(input, input.size, target))
                    val output = DatagramPacket(ByteArray(1600), 1600)
                    socket.receive(output)
                    assertArrayEquals("UDP $mode", input, output.data.copyOf(output.length))
                }
                ProxyVpnService.stopAndWait()
            }
        } finally {
            UnifiedAutoCoordinator.stop()
            registry.vault.edit { doc -> added.forEach { doc.optJSONObject("proxyProfiles")?.remove(it) } }
            instrumentation.runOnMainSync { activity.finish() }
            ca.delete()
        }
        Unit
    }
}
