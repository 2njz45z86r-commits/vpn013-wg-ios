// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import org.json.JSONArray
import org.json.JSONObject

/** Constructs only the supported outbound. Imported JSON is never passed into the core. */
object ProxyConfiguration {
    fun outbound(profile: ProxyProfile, resolvedHost: String? = null, additionalHosts: Map<String, String> = emptyMap()): JSONObject {
        require(profile.members.isEmpty()) { "Для группы требуется выбрать проверенный сервер" }
        require(resolvedHost == null || numericAddress(resolvedHost)) { "Адрес подключения не подтверждён" }
        if (profile.isHysteria) {
            val node = JSONObject().put("version", 2).put("address", resolvedHost ?: profile.host).put("port", profile.port)
            val tls = JSONObject().put("serverName", profile.serverName).put("alpn", JSONArray().put("h3"))
            profile.options["pinSHA256"]?.let { tls.put("pinnedPeerCertSha256",it) }
            val stream = JSONObject().put("network","hysteria").put("security","tls").put("tlsSettings",tls)
                .put("hysteriaSettings",JSONObject().put("version",2).put("auth",profile.userId))
            profile.options["vcn"]?.let { tls.put("verifyPeerCertByName",it) }
            val mask=JSONObject()
            profile.options["obfs"]?.let { method ->
                val settings=JSONObject().put("password",profile.options.getValue("obfs-password"))
                if (method=="gecko") settings.put("packetSize",profile.options.getValue("minPacketSize")+"-"+profile.options.getValue("maxPacketSize"))
                mask.put("udp",JSONArray().put(JSONObject().put("type","salamander").put("settings",settings)))
            }
            profile.options["mport"]?.let { mask.put("quicParams",JSONObject().put("udpHop",JSONObject().put("ports",it))) }
            if (mask.length()>0) stream.put("finalmask",mask)
            return JSONObject().put("tag","proxy").put("protocol","hysteria").put("settings",node).put("streamSettings",stream)
        }
        if (profile.protocol == "tuic") {
            val settings = JSONObject().put("address",resolvedHost ?: profile.host).put("port",profile.port)
                .put("uuid",profile.userId).put("password",profile.secondary).put("serverName",profile.serverName)
                .put("alpn", JSONArray(profile.options.getOrDefault("alpn","h3").split(','))).put("congestionControl",profile.options.getValue("congestion_control"))
                .put("udpRelayMode",profile.options.getValue("udp_relay_mode"))
            return JSONObject().put("tag","proxy").put("protocol","tuic").put("settings",settings)
        }
        val q = profile.options
        val user = JSONObject().put("id",profile.userId).put("encryption",q.getOrDefault("encryption","none"))
        q["flow"]?.takeIf { it.isNotEmpty() }?.let { user.put("flow", it) }
        val node = JSONObject().put("address", resolvedHost ?: profile.host).put("port", profile.port)
            .put("users", JSONArray().put(user))
        val stream = JSONObject().put("network", profile.transport).put("security", profile.security)
        val tls = JSONObject().put("serverName", profile.serverName)
        q["fp"]?.takeIf { it.isNotEmpty() }?.let { tls.put("fingerprint", it) }
        q["alpn"]?.let { tls.put("alpn", JSONArray(it.split(','))) }
        if (profile.security == "tls") {
            q["pcs"]?.let { tls.put("pinnedPeerCertSha256",it) }
            tls.put("allowInsecure", false)
            stream.put("tlsSettings", tls)
        } else if (profile.security == "reality") {
            tls.put("publicKey", q.getValue("pbk")).put("shortId", q["sid"] ?: "")
            q["spx"]?.let { tls.put("spiderX", it) }
            q["pqv"]?.let { tls.put("mldsa65Verify", it) }
            stream.put("realitySettings", tls)
        }
        when (profile.transport) {
            "httpupgrade" -> {
                val upgrade=JSONObject().put("path",q["path"] ?: "/")
                q["host"]?.takeIf { it.isNotEmpty() }?.let { upgrade.put("host",it) }
                stream.put("httpupgradeSettings",upgrade)
            }
            "ws" -> {
                val ws = JSONObject().put("path", q["path"] ?: "/")
                q["host"]?.takeIf { it.isNotEmpty() }?.let { ws.put("headers", JSONObject().put("Host", it)) }
                stream.put("wsSettings", ws)
            }
            "grpc" -> {
                val grpc = JSONObject().put("serviceName", q["serviceName"] ?: "")
                    .put("multiMode", q["mode"] == "multi")
                q["authority"]?.takeIf { it.isNotEmpty() }?.let { grpc.put("authority", it) }
                stream.put("grpcSettings", grpc)
            }
            "xhttp" -> {
                val xhttp = ProxyXHTTPOptions.settings(profile)
                if (resolvedHost != null) xhttp.optJSONObject("downloadSettings")?.let { download ->
                    val original = download.getString("address")
                    val physical = additionalHosts[original] ?: error("Адрес загрузки XHTTP не подтверждён")
                    check(numericAddress(physical)) { "Адрес загрузки XHTTP не подтверждён" }
                    download.put("address", physical)
                }
                stream.put("xhttpSettings", xhttp)
            }
        }
        val settings = when(profile.protocol) {
            "vless" -> JSONObject().put("vnext",JSONArray().put(node))
            "vmess" -> {
                user.remove("encryption")
                user.put("security", profile.cipher)
                JSONObject().put("vnext",JSONArray().put(node))
            }
            "trojan", "shadowsocks" -> {
                node.remove("users")
                node.put("password", profile.userId)
                if (profile.protocol == "shadowsocks") node.put("method",profile.cipher)
                JSONObject().put("servers",JSONArray().put(node))
            }
            else -> error("Неизвестный протокол")
        }
        return JSONObject().put("tag", "proxy").put("protocol", profile.protocol)
            .put("settings", settings)
            .put("streamSettings", stream)
    }
    private fun numericAddress(host: String): Boolean = try {
        if (host.contains(':')) !host.contains('%') && java.net.URI("https://[$host]/").host != null
        else host.split('.').let { parts -> parts.size == 4 && parts.all { it.matches(Regex("0|[1-9][0-9]{0,2}")) && it.toInt() <= 255 } }
    } catch (_: Exception) { false }
    fun tunnel(profile: ProxyProfile, resolvedHost: String, additionalHosts: Map<String, String> = emptyMap()): String = JSONObject()
        .put("log", JSONObject().put("loglevel", "none"))
        .put("inbounds", JSONArray().put(JSONObject().put("tag", "vpn013-tun").put("protocol", "tun")
            .put("settings", JSONObject().put("name", "vpn013").put("MTU", 1280).put("userLevel", 0))))
        .put("outbounds", JSONArray().put(outbound(profile, resolvedHost, additionalHosts)))
        .put("stats", JSONObject())
        .put("policy", JSONObject().put("system", JSONObject().put("statsInboundUplink", true).put("statsInboundDownlink", true)))
        .toString()
    fun probe(profile: ProxyProfile, resolvedHost: String, additionalHosts: Map<String, String> = emptyMap()): String = JSONObject()
        .put("log", JSONObject().put("loglevel", "none"))
        .put("outbounds", JSONArray().put(outbound(profile, resolvedHost, additionalHosts))).toString()
}
