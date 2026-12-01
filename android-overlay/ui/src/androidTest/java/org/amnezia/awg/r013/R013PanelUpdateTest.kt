// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.amnezia.awg.crypto.KeyPair
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.MessageDigest
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class R013PanelUpdateTest {
    @Test fun archivedAwgVlessOrderAndEncryptionSurviveUpdate() {
        val ctx=InstrumentationRegistry.getInstrumentation().targetContext
        require(ctx.packageName=="com.vpn013.awg.debug")
        val version=ctx.packageManager.getPackageInfo(ctx.packageName,0).longVersionCode
        val registry=ProfileRegistry.get(ctx)
        val store=ProxyRegistry(registry.vault)
        val file=File(ctx.filesDir,"panel-upgrade-proof.json")
        fun digest(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        fun disk()=digest(File(ctx.filesDir,"r013-vault.bin").readBytes())
        if(InstrumentationRegistry.getArguments().getString("phase")=="before"){
            assertEquals(23L,version)
            val name="Q1712-"+UUID.randomUUID().toString().take(6)
            val key=KeyPair().privateKey.toBase64()
            val peer=KeyPair().publicKey.toBase64()
            registry.create(name,ProfileRegistry.parse("[Interface]\nPrivateKey = $key\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = $peer\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n"))
            val id=store.importText(ProxyProfile.Section.INCY,"vless://"+UUID.randomUUID()+"@127.0.0.1:443?security=tls&sni=fixture.test#Update").single()
            registry.vault.edit { it.getJSONObject("orders").put(name,JSONObject().put("expiry",1893456000000L)) }
            file.writeText(JSONObject().put("disk",disk()).put("clear",digest(registry.vault.read().toString().toByteArray())).put("uid",ctx.applicationInfo.uid).put("name",name).put("id",id).toString())
        } else {
            assertEquals(24L,version)
            val before=JSONObject(file.readText())
            assertEquals(before.getString("disk"),disk())
            assertEquals(before.getString("clear"),digest(registry.vault.read().toString().toByteArray()))
            assertEquals(before.getInt("uid"),ctx.applicationInfo.uid)
            val name=before.getString("name")
            val id=before.getString("id")
            assertEquals(1,registry.config(name).peers.size)
            assertTrue(store.list(ProxyProfile.Section.INCY).any { it.id==id })
            assertEquals(1893456000000L,registry.vault.read().getJSONObject("orders").getJSONObject(name).getLong("expiry"))
            registry.delete(name)
            registry.vault.edit { it.getJSONObject("proxyProfiles").remove(id);it.getJSONObject("orders").remove(name) }
            file.delete()
        }
    }
}
