// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.amnezia.awg.Application
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

@RunWith(AndroidJUnit4::class)
class R013PanelCompatibilityTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val section = ProxyProfile.Section.INCY
    private val registry get() = ProfileRegistry.get(context)
    private fun fixture(name: String): String {
        check(context.packageName == "com.vpn013.awg.debug")
        return File(context.getExternalFilesDir(null),"review/$name").readText()
    }
    private fun removeCreated(ids: Collection<String>) {
        registry.vault.edit { document -> ids.forEach { document.optJSONObject("proxyProfiles")?.remove(it) } }
    }

    @Test fun panelWireLinksDecodeAndTelegramRequiresAnOfficialProxyUri() {
        val privateKey=org.amnezia.awg.crypto.KeyPair().privateKey.toBase64()
        val publicKey=org.amnezia.awg.crypto.KeyPair().publicKey.toBase64()
        val raw="wireguard://"+PanelLinks.encode(privateKey)+"@127.0.0.1:51820?publickey="+PanelLinks.encode(publicKey)+"&address=10.72.0.2%2F32&mtu=1280#Test"
        val wire=PanelSystemLinks.wire(raw)
        assertEquals("Test",wire.first)
        val plain=ProfileRegistry.parse(wire.second)
        val awg="vpn://"+java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(wire.second.toByteArray())
        assertEquals(plain.toAwgQuickString(),ProfileRegistry.parse(PanelSystemLinks.wire(awg).second).toAwgQuickString())
        val telegram="tg://proxy?server=127.0.0.1&port=443&secret="+"ab".repeat(16)
        assertEquals(telegram,PanelSystemLinks.telegram(telegram))
        assertTrue(runCatching { PanelSystemLinks.telegram(telegram.replace("tg://proxy?","tg://resolve?")) }.isFailure)
        val hy=PanelLinks.parse("hy2://fixture@127.0.0.1:443/?sni=fixture.test&pinSHA256="+"ab".repeat(32)+
            "&obfs=gecko&obfs-password=synthetic&minPacketSize=256&maxPacketSize=1024&mport=41000-41003",section)
        val built=ProxyConfiguration.outbound(hy)
        val copy=ProxyImport.fromOutbound(built,section)
        assertEquals(hy.options,copy.options)
        val tuic=PanelLinks.parse("tuic://"+java.util.UUID.randomUUID()+":synthetic@127.0.0.1:443?alpn=h3%2Cspdy%2F3.1&allow_insecure=0",section)
        val tls=ProxyConfiguration.outbound(tuic,"127.0.0.1").getJSONObject("settings")
        assertEquals(listOf("h3","spdy/3.1"),(0 until tls.getJSONArray("alpn").length()).map { tls.getJSONArray("alpn").getString(it) })
    }

    @Test fun panelPayloadPersistsThreeTypedAutoGroupsAndAllNamedProfiles() {
        val store = ProxyRegistry(registry.vault)
        val before = store.list(section).map { it.id }.toSet()
        val imported = store.importText(section,fixture("panel-subscription.json"))
        try {
            val rows = ProxyRegistry(registry.vault).list(section)
            assertTrue(rows.map { it.id }.containsAll(before))
            val profiles = rows.filter { it.id in imported }.map { it.profile }
            assertEquals(34,profiles.size)
            val groups = profiles.filter { it.members.isNotEmpty() }.associateBy { it.autoMode }
            assertEquals(setOf("normal","hysteria","lte"),groups.keys)
            for ((mode,count) in mapOf("normal" to 13,"hysteria" to 13,"lte" to 5)) {
                val leaves = groups.getValue(mode).members
                assertEquals(count,leaves.size)
                assertTrue(leaves.all { ProxyConfiguration.outbound(it).getString("protocol") == if(mode=="hysteria") "hysteria" else "vless" })
            }
            assertEquals(13,profiles.count { it.members.isEmpty() && it.protocol=="hysteria" })
            assertEquals(18,profiles.count { it.members.isEmpty() && it.protocol=="vless" })
        } finally { removeCreated(imported) }
    }

    @Test fun eachSubscriptionAutoChoosesItsReachableProtocolAndCarriesData() = runBlocking {
        val fixture=JSONObject(fixture("panel-traffic.json"))
        val urls=fixture.getJSONObject("urls")
        val activity=instrumentation.startActivitySync(Intent(context,R013HomeActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val store=ProxyRegistry(registry.vault)
        val added=mutableListOf<String>()
        val network=context.getSystemService(ConnectivityManager::class.java)
        try {
            Application.getTunnelManager().getTunnels()
            UnifiedAutoCoordinator.stop()
            for ((mode,desc,proto) in listOf(
                Triple("normal","VLESS · минимальный пинг · VPN013","vless"),
                Triple("hysteria","Hysteria 2 · QUIC · VPN013","hysteria"),
                Triple("lte","VLESS · БС (LTE) · VPN013","vless"))) {
                val good=ProxyConfiguration.outbound(PanelLinks.parse(urls.getString(proto),section)).put("tag","member-ok")
                val dead=JSONObject(good.toString()).put("tag","member-dead")
                val settings=dead.getJSONObject("settings")
                if(proto=="vless") settings.getJSONArray("vnext").getJSONObject(0).put("port",1)
                else settings.put("port",1)
                val balance=JSONObject().put("strategy",JSONObject().put("type","leastPing")).put("selector",org.json.JSONArray().put("member-"))
                val doc=JSONObject().put("remarks","auto-$mode").put("meta",JSONObject().put("serverDescription",desc))
                    .put("routing",JSONObject().put("balancers",org.json.JSONArray().put(balance)))
                    .put("outbounds",org.json.JSONArray().put(dead).put(good))
                val id=store.importText(section,doc.toString()).single()
                added.add(id)
                ProxyRouting.save(registry.vault,id,ProxyRouting.Rules(russianDirect=false))
                ProxyVpnService.start(context,id)
                val end=android.os.SystemClock.elapsedRealtime()+45_000
                while(android.os.SystemClock.elapsedRealtime()<end &&
                    (ProxyVpnService.activeId!=id || network.getNetworkCapabilities(network.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)!=true)) {
                    if(ProxyVpnService.lastError!=null) break
                    kotlinx.coroutines.delay(100)
                }
                assertEquals("$mode "+ProxyVpnService.lastError,id,ProxyVpnService.activeId)
                assertEquals("member-ok",ProxyVpnService.activeMember)
                val active=requireNotNull(network.activeNetwork)
                val response=active.openConnection(java.net.URL("https://cp.cloudflare.com/generate_204"),java.net.Proxy.NO_PROXY) as java.net.HttpURLConnection
                try { response.connectTimeout=6000;response.readTimeout=6000;response.instanceFollowRedirects=false;assertEquals(204,response.responseCode) }
                finally { response.disconnect() }
                ProxyVpnService.stopAndWait()
            }
        } finally { UnifiedAutoCoordinator.stop();removeCreated(added);instrumentation.runOnMainSync { activity.finish() } }
        Unit
    }

    @Test fun stalledIncyWithLiveTunFailsOverToAwgAndManualStopPersists() = runBlocking {
        val paths=JSONObject(fixture("panel-traffic.json"))
        val instanceName=fixture("panel-instance.txt").trim()
        require(instanceName.matches(Regex("panel-peer-[0-9]{10}")))
        val flag="/data/local/tmp/vpn013-panel-1712/$instanceName.json.disconnect"
        fun shell(command: String) {
            android.os.ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).use { it.readBytes() }
        }
        val activity=instrumentation.startActivitySync(Intent(context,R013HomeActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val manager=Application.getTunnelManager()
        manager.getTunnels()
        UnifiedAutoCoordinator.stop()
        val previous=registry.vault.read()
        val name="PanelAWG"
        try {
            // The test replaces only the dedicated debug emulator vault and restores all prior data.
            registry.vault.write(JSONObject().put("schema",1).put("profiles",JSONObject()).put("orders",JSONObject()).put("automaticEnabled",false))
            manager.reloadPrivateStore()
            val config=paths.getString("wg")
            require(listOf("Jc = 3","S1 = 17","S2 = 29","H1 = 40101","H4 = 40104").all { config.contains(it) })
            registry.create(name,ProfileRegistry.parse(config))
            manager.reloadPrivateStore()
            registry.setAutomaticEnabled(true)
            val wg=manager.getTunnels().single { it.name==name }
            val id=ProxyRegistry(registry.vault).importText(section,paths.getJSONObject("urls").getString("vless")).single()
            UnifiedAutoCoordinator.connect(context,UnifiedAutoCoordinator.Candidate("INCY",id))
            suspend fun until(label:String,seconds:Int,ok:()->Boolean) {
                val end=android.os.SystemClock.elapsedRealtime()+seconds*1000
                val observations=linkedSetOf<String>()
                val snapshots=File(context.getExternalFilesDir(null),"review/panel-transition.txt")
                while(android.os.SystemClock.elapsedRealtime()<end && !ok()) {
                    val state="proxy="+(ProxyVpnService.activeId==id)+" wg="+wg.state+" state="+UnifiedAutoCoordinator.status+" error="+ProxyVpnService.lastError
                    if(observations.add(state)) snapshots.appendText(label+" "+state+"\n")
                    kotlinx.coroutines.delay(200)
                }
                assertTrue(label+"; "+observations.joinToString(" | "), ok())
            }
            until("Initial INCY HTTPS",125) { ProxyVpnService.activeId==id && UnifiedAutoCoordinator.confirmedAt!=null }
            shell("touch $flag")
            assertEquals(id,ProxyVpnService.activeId)
            val before=UnifiedAutoCoordinator.confirmedAt!!
            until("Subsequent AWG HTTPS",190) {
                ProxyVpnService.activeId==null && wg.state==org.amnezia.awg.backend.Tunnel.State.UP &&
                    (UnifiedAutoCoordinator.confirmedAt ?: 0L)>before
            }
            val connectivity=context.getSystemService(ConnectivityManager::class.java)
            assertTrue(connectivity.getNetworkCapabilities(connectivity.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true)
            UnifiedAutoCoordinator.stop()
            shell("rm -f $flag")
            kotlinx.coroutines.delay(17_000)
            assertNull(UnifiedAutoCoordinator.confirmedAt)
            assertNull(ProxyVpnService.activeId)
            assertEquals(org.amnezia.awg.backend.Tunnel.State.DOWN,wg.state)
        } finally {
            UnifiedAutoCoordinator.stop()
            shell("rm -f $flag")
            registry.vault.write(previous)
            manager.reloadPrivateStore()
            instrumentation.runOnMainSync { activity.finish() }
        }
        Unit
    }

    @Test fun freshPanelProtocolsCarryAChallengeThroughAndroidTun() = runBlocking {
        val paths = JSONObject(fixture("panel-traffic.json"))
        val urls=paths.getJSONObject("urls")
        val expected=listOf("hysteria","vless","trojan","vmess","aes-128-gcm","2022-blake3-aes-128-gcm")
        val nonce=paths.getString("nonce")
        require(nonce.matches(Regex("[a-f0-9-]{36}")))
        val port=paths.getInt("port")
        require(port in 1024..65535)
        val activity=instrumentation.startActivitySync(Intent(context,R013HomeActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val manager=context.getSystemService(ConnectivityManager::class.java)
        val store=ProxyRegistry(registry.vault)
        val added=mutableListOf<String>()
        val passed=mutableListOf<String>()
        val failures=linkedMapOf<String,String>()
        val proof=File(context.getExternalFilesDir(null),"review/protocol-results.json")
        fun condition(predicate:()->Boolean) {
            val end=android.os.SystemClock.elapsedRealtime()+65_000
            while(android.os.SystemClock.elapsedRealtime()<end && !predicate()) Thread.sleep(100)
            assertTrue("reachedActive=" + (ProxyVpnService.activeId!=null) + ", systemVPN=" + (manager.getNetworkCapabilities(manager.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true) + ", error=" + ProxyVpnService.lastError, predicate())
        }
        try {
            Application.getTunnelManager().getTunnels()
            UnifiedAutoCoordinator.stop()
            for(key in expected) {
                val id=store.importText(section,urls.getString(key)).single()
                added.add(id)
                ProxyRouting.save(registry.vault,id,ProxyRouting.Rules(russianDirect=false))
                try {
                ProxyVpnService.start(context,id)
                condition { ProxyVpnService.activeId==id && manager.getNetworkCapabilities(manager.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true }
                fun exchange(){
                requireNotNull(manager.activeNetwork).socketFactory.createSocket().use { socket ->
                    socket.soTimeout=15_000
                    socket.connect(InetSocketAddress("198.18.0.1",port),10_000)
                    socket.getOutputStream().write("GET /$nonce HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n".toByteArray())
                    val input=socket.getInputStream()
                    val headers=java.io.ByteArrayOutputStream()
                    var suffix=0
                    while (headers.size()<2048 && suffix!=0x0d0a0d0a) {
                        val octet=input.read()
                        assertTrue("Incomplete HTTP response",octet>=0)
                        headers.write(octet)
                        suffix=(suffix shl 8) or octet
                    }
                    val status=headers.toString("US-ASCII")
                    assertTrue("$key must return HTTP 200",status.startsWith("HTTP/1.1 200"))
                    assertTrue("Expected a complete bounded echo response",status.lineSequence().any { it.trim().equals("Content-Length: ${nonce.length}",true) })
                    assertEquals("$key must carry the private challenge",nonce,input.readNBytes(nonce.length).toString(Charsets.US_ASCII))
                }
                }
                try { exchange() } catch (_: java.net.SocketTimeoutException) {
                    assertEquals("The same route must receive the bounded retry",id,ProxyVpnService.activeId)
                    exchange()
                }
                condition { val stats=ProxyVpnService.statistics(); stats!=null && stats.optLong("rx")>0 && stats.optLong("tx")>0 }
                passed.add(key)
                proof.writeText(JSONObject().put("passed",org.json.JSONArray(passed)).toString())
                } catch (failure: Exception) {
                    failures[key]=failure.javaClass.simpleName
                } catch (failure: AssertionError) {
                    failures[key]=failure.message ?: "data verification failed"
                } finally { ProxyVpnService.stopAndWait() }
            }
            assertTrue("Protocol exchange failures: $failures; passed: $passed",failures.isEmpty())
        } finally {
            UnifiedAutoCoordinator.stop()
            removeCreated(added)
            instrumentation.runOnMainSync { activity.finish() }
        }
        Unit
    }
}
