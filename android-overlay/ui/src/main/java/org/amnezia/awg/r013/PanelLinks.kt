// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import org.json.JSONObject
import java.net.URI
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64
import java.util.Locale
import java.util.UUID

/** Converts panel credentials into bounded values consumed by our own configuration builder. */
internal object PanelLinks {
    private const val transportId = "00000000-0000-4000-8000-000000000001"
    private val vmessCiphers = setOf("auto","aes-128-gcm","chacha20-poly1305")
    private val ssCiphers = setOf("aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305")
    private fun invalid(): Nothing = throw IllegalArgumentException("Некорректная или неподдерживаемая ссылка панели")
    internal fun encode(value: String): String = URLEncoder.encode(value,"UTF-8").replace("+","%20")
    private fun decode(text: String): String = URI("x://x/?x=" + text.replace("+","%2B")).query.substring(2)
    private fun clean(value: String, limit: Int): String {
        if (value.toByteArray().size > limit || value.any { it.code < 32 || it.code == 127 || it == '\uFFFD' }) invalid()
        return value
    }
    private fun base64(text: String): String {
        val bytes = try { Base64.getUrlDecoder().decode(text) } catch (_: IllegalArgumentException) { Base64.getDecoder().decode(text) }
        return Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()
    }
    private fun uuid(value: String): String {
        val id = UUID.fromString(value).toString()
        if (!id.equals(value,true)) invalid()
        return id
    }
    private fun endpoint(host: String, port: Int): String {
        val h = host.removeSurrounding("[","]")
        return (if (h.contains(':')) "[$h]" else h) + ":" + port
    }
    private fun fields(uri: URI): MutableMap<String,String> {
        val result=linkedMapOf<String,String>()
        if (uri.rawQuery.isNullOrEmpty()) return result
        for (pair in uri.rawQuery.split('&')) {
            val pos=pair.indexOf('=')
            if (pos<1) invalid()
            val key=clean(decode(pair.substring(0,pos)),64)
            if (result.put(key,clean(decode(pair.substring(pos+1)),if (key=="extra") 16384 else 4096))!=null) invalid()
        }
        return result
    }
    fun parse(input: String, section: ProxyProfile.Section): ProxyProfile {
        try {
            val text=input.trim()
            if(text.toByteArray().size>65536) invalid()
            val scheme=text.substringBefore(':').lowercase(Locale.ROOT)
            if(scheme=="vmess") return vmess(text.substringAfter("://"),section)
            if(scheme !in setOf("trojan","ss","tuic")) return ProxyXHTTPOptions.checked(ProxyProfile.parseTransportURI(text,section))
            val uri=URI(text)
            val host=uri.host ?: invalid()
            val q=fields(uri)
            if(uri.port !in 1..65535 || uri.rawPath !in setOf("","/")) invalid()
            var auth=uri.rawUserInfo ?: invalid()
            val name=uri.fragment?.takeIf { it.isNotBlank() } ?: host
            if(scheme=="tuic") {
                val parts=auth.split(':',limit=2)
                if(parts.size!=2) invalid()
                return create("tuic",name,host,uri.port,uuid(decode(parts[0])),"",decode(parts[1]),q,section)
            }
            auth=decode(auth)
            if(scheme=="trojan") return create("trojan",name,host,uri.port,auth,"","",q,section)
            if (!auth.contains(':')) auth=base64(auth)
            if (!auth.contains(':')) invalid()
            return create("shadowsocks",name,host,uri.port,auth.substringAfter(':'),auth.substringBefore(':'),"",q,section)
        } catch (_: Exception) { invalid() }
    }
    private fun vmess(data: String, section: ProxyProfile.Section): ProxyProfile {
        val o=JSONObject(base64(data))
        val allowed=setOf("v","ps","add","port","id","aid","scy","net","type","host","path","tls","sni","fp","alpn","pcs","pbk","sid","spx","serviceName","authority","mode","extra")
        if(o.keys().asSequence().any { it !in allowed }) invalid()
        fun value(key:String, default:String=""):String {
            val v=o.opt(key) ?: return default
            if(v is String) return clean(v,if(key=="extra")16384 else 4096)
            if(key in setOf("v","aid","port") && (v is Int || v is Long)) return v.toString()
            if(key=="extra" && v is JSONObject) return v.toString()
            invalid()
        }
        if(value("v","2")!="2" || value("aid","0") !in setOf("","0")) invalid()
        val net=value("net","tcp")
        val opts=linkedMapOf("type" to net,"security" to value("tls").ifEmpty{"none"})
        for(k in listOf("sni","fp","alpn","pcs","pbk","sid","spx","mode","extra")) value(k).takeIf{it.isNotEmpty()}?.let{opts[k]=it}
        val head=value("type")
        when(net) {
            "grpc" -> {
                opts["serviceName"]=value("serviceName",value("path"))
                value("authority",value("host")).takeIf{it.isNotEmpty()}?.let { opts["authority"]=it }
                if(head in setOf("gun","multi")) opts["mode"]=head else if(head !in setOf("","none")) invalid()
            }
            "ws","xhttp","splithttp","httpupgrade" -> {
                for(k in listOf("host","path")) value(k).takeIf{it.isNotEmpty()}?.let {opts[k]=it}
                if(head !in setOf("","none")) { if(net !in setOf("xhttp","splithttp")) invalid();opts["mode"]=head }
            }
            else -> if(head !in setOf("","none")) invalid()
        }
        val host=value("add")
        return create("vmess",value("ps",host),host,value("port").toInt(),uuid(value("id")),value("scy","auto").ifEmpty{"auto"},"",opts,section)
    }
    fun create(protocol:String,name:String,host:String,port:Int,user:String,cipher:String,secondary:String,
               options:Map<String,String>,section:ProxyProfile.Section):ProxyProfile {
        if(user.isEmpty() || clean(user,4096).isEmpty() || clean(name,128).isEmpty() || port !in 1..65535) invalid()
        val opts=LinkedHashMap(options)
        val security=opts["security"] ?: if(protocol in setOf("trojan","tuic")) "tls" else "none"
        if(protocol=="tuic") {
            if(opts.keys.any { it !in setOf("congestion_control","udp_relay_mode","alpn","sni","allow_insecure") } ||
                opts.getOrDefault("allow_insecure","0") !in setOf("0","false")) invalid()
            val alpn=opts.getOrDefault("alpn","h3").split(',')
            if(alpn.size !in 1..8 || alpn.distinct().size!=alpn.size || alpn.any { a -> a.length !in 1..255 || a.any { it.code !in 33..126 } }) invalid()
            if(uuid(user)!=user.lowercase(Locale.ROOT) || clean(secondary,4096).isEmpty()) invalid()
            opts.putIfAbsent("congestion_control","bbr");opts.putIfAbsent("udp_relay_mode","native")
            if(opts["congestion_control"] !in setOf("bbr","cubic","new_reno") || opts["udp_relay_mode"] !in setOf("native","quic")) invalid()
        } else {
            if(opts.containsKey("encryption") || opts.getOrDefault("flow","").isNotEmpty() || secondary.isNotEmpty()) invalid()
            when(protocol) {
                "trojan" -> if(security !in setOf("tls","reality") || cipher.isNotEmpty()) invalid()
                "vmess" -> if(uuid(user)!=user.lowercase(Locale.ROOT) || cipher !in vmessCiphers) invalid()
                "shadowsocks" -> {
                    if(cipher !in ssCiphers) invalid()
                    if(cipher.startsWith("2022-")) {
                        val len=if(cipher.endsWith("aes-128-gcm")) 16 else 32
                        val keys=user.split(':')
                        if(keys.size>8 || keys.any { Base64.getDecoder().decode(it).size!=len }) invalid()
                    }
                }
                else -> invalid()
            }
            if(security=="none" && opts.keys.any { it in setOf("sni","fp","alpn","pcs","pbk","sid","pqv","spx") && !opts[it].isNullOrEmpty() }) invalid()
        }
        // Reuse the same transport and host validation as VLESS. The temporary ID
        // does not enter the credential model or the outbound.
        val q = if(protocol=="tuic") linkedMapOf("sni" to opts.getOrDefault("sni",host.removeSurrounding("[","]"))) else LinkedHashMap(opts)
        q["security"]=if(security=="none") "tls" else security
        q.entries.removeAll { it.key=="alpn" && it.value.isEmpty() }
        val query=q.entries.joinToString("&"){encode(it.key)+"="+encode(it.value)}
        val uri="vless://$transportId@"+endpoint(host,port)+"?"+query+"#"+encode(name)
        val validated=ProxyXHTTPOptions.checked(ProxyProfile.parseTransportURI(uri,section))
        val saved=if(protocol=="tuic") opts else LinkedHashMap(validated.options).apply { put("security",security) }
        return ProxyProfile.panel(validated,protocol,user,cipher,secondary,security,saved)
    }
    fun restore(record:JSONObject):ProxyProfile {
        val opts=record.getJSONObject("options")
        return create(record.getString("protocol"),record.getString("name"),record.getString("host"),record.getInt("port"),
            record.getString("user"),record.optString("cipher"),record.optString("secondary"),opts.keys().asSequence().associateWith{opts.getString(it)},
            ProxyProfile.Section.valueOf(record.getString("section")))
    }
}
