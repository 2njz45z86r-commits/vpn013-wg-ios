// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64

internal object PanelSystemLinks {
    fun isWire(s:String)=s.startsWith("wireguard://",true)||s.startsWith("vpn://",true)
    fun isTelegram(s:String)=s.startsWith("tg://proxy?",true)
    private fun text(s:String):String {
        val value=URLDecoder.decode(s.replace("+","%2B"),"UTF-8")
        require(value.isNotEmpty() && value.length<=4096 && value.none{it.code<32||it.code==127})
        return value
    }
    private fun query(u:URI):Map<String,String> {
        val result=linkedMapOf<String,String>()
        for (p in requireNotNull(u.rawQuery).split('&')) {
            val pos=p.indexOf('=')
            require(pos>0 && result.put(text(p.substring(0,pos)),text(p.substring(pos+1)))==null)
        }
        return result
    }
    private fun host(h:String):String {
        if(h.contains(':')) {
            val plain=h.removeSurrounding("[","]")
            require(!plain.contains('%') && URI("https://[$plain]/").host!=null)
            return "[$plain]"
        }
        require(h.length in 1..253 && h.split('.').all{it.matches(Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"))})
        return h
    }
    fun telegram(raw:String):String {
        require(raw.length<=4096)
        val u=URI(raw);require(u.scheme.equals("tg",true)&&u.rawAuthority=="proxy"&&u.rawPath.isEmpty()&&u.rawFragment==null)
        val q=query(u);require(q.keys==setOf("server","port","secret"))
        host(q.getValue("server"));require(q.getValue("port").toInt() in 1..65535)
        val secret=q.getValue("secret")
        require(secret.length in 32..1024 && secret.length%2==0 && secret.all{it in "0123456789abcdefABCDEF"})
        return raw
    }
    fun wire(raw:String):Pair<String,String> {
        val source=raw.trim()
        require(source.length<=100000)
        if(source.startsWith("vpn://",true)) {
            val encoded=source.substring(6)
            val bytes=Base64.getUrlDecoder().decode(encoded)
            require(bytes.size in 1..65536)
            val conf=Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
            require(conf.lineSequence().any{it.trim()=="[Interface]"} && conf.lineSequence().any{it.trim()=="[Peer]"})
            return "AmneziaWG" to conf
        }
        val u=URI(source)
        require(u.scheme.equals("wireguard",true)&&u.rawPath in setOf("","/")&&u.port in 1..65535)
        val q=query(u)
        require(q.keys.all{it in setOf("publickey","address","mtu","dns","presharedkey","keepalive")})
        fun key(v:String):String {require(Base64.getDecoder().decode(v).size==32);return v}
        val conf=buildString{
            appendLine("[Interface]")
            appendLine("PrivateKey = "+key(text(requireNotNull(u.rawUserInfo))))
            appendLine("Address = "+q.getValue("address"))
            q["mtu"]?.let{require(it.toInt() in 576..65535);appendLine("MTU = $it")}
            q["dns"]?.let{appendLine("DNS = $it")}
            appendLine("[Peer]");appendLine("PublicKey = "+key(q.getValue("publickey")))
            q["presharedkey"]?.let{appendLine("PresharedKey = "+key(it))}
            appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
            appendLine("Endpoint = "+host(requireNotNull(u.host))+":"+u.port)
            q["keepalive"]?.let{require(it.toInt() in 0..65535);appendLine("PersistentKeepalive = $it")}
        }
        return (u.fragment?.takeIf{ProfileRegistry.validName(it)} ?: "WireGuard") to conf
    }
}
