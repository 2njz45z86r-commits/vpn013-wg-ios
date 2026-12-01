// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import org.json.JSONArray
import org.json.JSONObject

/** A JSON document is data, never a runnable core configuration. Only validated outbound profiles reach the engine. */
object ProxyImport {
    private fun invalid(): Nothing = throw IllegalArgumentException("Некорректная или неподдерживаемая конфигурация панели")
    private fun fields(value: JSONObject, allowed: Set<String>) {
        if (value.keys().asSequence().any { it !in allowed }) invalid()
    }
    private fun string(value: JSONObject, key: String, fallback: String = ""): String {
        if (!value.has(key)) return fallback
        return value.opt(key) as? String ?: invalid()
    }
    private fun one(value: JSONObject, key: String): JSONObject {
        val array = value.optJSONArray(key) ?: invalid()
        if (array.length() != 1) invalid()
        return array.optJSONObject(0) ?: invalid()
    }
    fun parse(text: String, section: ProxyProfile.Section): List<ProxyProfile> {
        if (text.toByteArray(Charsets.UTF_8).size > 8_388_608) invalid()
        val trimmed = text.trim()
        if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return ProxyProfile.parseList(text, section) { raw ->
            PanelLinks.parse(raw,section)
        }
        // Bound parser recursion before allocating JSONObject/JSONArray on a caller-supplied document.
        var depth = 0; var quoted = false; var escaped = false
        for (character in trimmed) {
            if (quoted) {
                if (escaped) escaped = false
                else if (character == '\\') escaped = true
                else if (character == '"') quoted = false
            } else when (character) {
                '"' -> quoted = true
                '{', '[' -> { depth++; if (depth > 24) invalid() }
                '}', ']' -> { depth--; if (depth < 0) invalid() }
            }
        }
        if (depth != 0 || quoted) invalid()
        try {
            val documents = if (trimmed.startsWith('[')) JSONArray(trimmed) else JSONArray().put(JSONObject(trimmed))
            if (documents.length() !in 1..100) invalid()
            // Only collapse the provider's documented failover bundle. Ordinary
            // multi-document Xray input may legitimately contain several nodes.
            val reserveDescriptions = setOf("Автоматический резерв", "Россия напрямую · Автоматический резерв", "Маршрутизация сайтов · Автоматический резерв")
            fun description(index: Int): String = documents.optJSONObject(index)?.optJSONObject("meta")
                ?.optString("serverDescription", "")?.substringBefore(". Тест на ") ?: ""
            val autoDescription = description(0)
            val autoIsProvider = autoDescription == "Автовыбор по задержке" ||
                reserveDescriptions.any { autoDescription == "Автовыбор по задержке · $it" }
            val providerBundle = documents.length() > 1 && autoIsProvider &&
                documents.optJSONObject(0)?.optString("remarks") == "⚡ Авто · минимальный пинг" &&
                (1 until documents.length()).all { index ->
                    val doc = documents.optJSONObject(index)
                    val outbounds = doc?.optJSONArray("outbounds")
                    val primary = outbounds?.optJSONObject(0)
                    description(index) in reserveDescriptions && doc != null && outbounds != null && primary != null &&
                        primary.optString("protocol") == "vless" && primary.optString("tag") == doc.optString("remarks") &&
                        (1 until outbounds.length()).all { j ->
                            val outbound = outbounds.optJSONObject(j)
                            outbound != null && (outbound.optString("protocol") != "vless" ||
                                listOf("backup-", "lte-entry-").any { outbound.optString("tag").startsWith(it) })
                        }
                }
            val result = mutableListOf<ProxyProfile>()
            for (i in 0 until documents.length()) {
                val document = documents.optJSONObject(i) ?: invalid()
                val outbounds = document.optJSONArray("outbounds") ?: JSONArray().put(document)
                if (outbounds.length() !in 1..100) invalid()
                val remark = document.optString("remarks", "")
                val desc=description(i)
                val mode=when(desc) {
                    "VLESS · минимальный пинг · VPN013" -> "normal"
                    "Hysteria 2 · QUIC · VPN013" -> "hysteria"
                    "VLESS · БС (LTE) · VPN013" -> "lte"
                    else -> null
                }
                if(mode!=null) {
                    val balancers=document.optJSONObject("routing")?.optJSONArray("balancers") ?: invalid()
                    if(balancers.length()!=1) invalid()
                    val balancer=balancers.getJSONObject(0)
                    if(balancer.optJSONObject("strategy")?.optString("type")!="leastPing") invalid()
                    val sel=balancer.optJSONArray("selector") ?: invalid()
                    if(sel.length() !in 1..64) invalid()
                    val prefixes=(0 until sel.length()).map { s -> (sel.opt(s) as? String)?.takeIf{it.isNotBlank()} ?: invalid() }
                    val leaves=(0 until outbounds.length()).map{outbounds.getJSONObject(it)}.filter { ob ->
                        val tag=string(ob,"tag")
                        ob.optString("protocol") !in setOf("freedom","blackhole","dns","loopback") && prefixes.any{tag.startsWith(it)}
                    }.map{fromOutbound(it,section)}
                    result.add(ProxyProfile.group(remark,mode,leaves))
                    continue
                }
                val automatic = remark == "⚡ Авто · минимальный пинг"
                // Multi-entry subscriptions include an automatic aggregate and
                // copies of all backup nodes in every named entry. The named
                // entry's first VLESS node is its primary server.
                if (providerBundle && automatic) continue
                var primaryAdded = false
                for (j in 0 until outbounds.length()) {
                    val outbound = outbounds.optJSONObject(j) ?: invalid()
                    val protocol = string(outbound, "protocol")
                    if (protocol in setOf("freedom", "blackhole", "dns", "loopback")) continue
                    if (protocol !in setOf("vless","hysteria","vmess","shadowsocks","trojan","tuic")) invalid()
                    val reserve=desc in reserveDescriptions && primaryAdded && (listOf("backup-","lte-entry-","reserve-").any{string(outbound,"tag").startsWith(it)})
                    if (providerBundle && primaryAdded || reserve) continue
                    result.add(fromOutbound(outbound, section))
                    primaryAdded = true
                    if (result.size > 100) invalid()
                }
            }
            if (result.isEmpty()) invalid()
            return result.toList()
        } catch (_: org.json.JSONException) { invalid() }
    }
    internal fun fromOutbound(outbound: JSONObject, section: ProxyProfile.Section): ProxyProfile {
        fields(outbound, setOf("tag", "protocol", "settings", "streamSettings"))
        val protocol = string(outbound, "protocol")
        if (protocol in setOf("vmess","shadowsocks","trojan","tuic")) return panelOutbound(outbound, protocol, section)
        if (protocol !in setOf("vless","hysteria")) invalid()
        if (protocol == "hysteria") {
            val settings = outbound.getJSONObject("settings")
            fields(settings, setOf("version","address","port"))
            val stream = outbound.getJSONObject("streamSettings")
            fields(stream, setOf("network","security","tlsSettings","hysteriaSettings","finalmask"))
            if (string(stream,"network") != "hysteria" || string(stream,"security") != "tls") invalid()
            val hy = stream.getJSONObject("hysteriaSettings")
            fields(hy, setOf("version","auth"))
            val tls = stream.getJSONObject("tlsSettings")
            fields(tls, setOf("alpn","serverName","allowInsecure","pinnedPeerCertSha256","verifyPeerCertByName"))
            if (tls.has("allowInsecure") && tls.opt("allowInsecure") != false) invalid()
            if (tls.has("alpn")) {
                val list = tls.getJSONArray("alpn")
                if (list.length() != 1 || list.opt(0) != "h3") invalid()
            }
            if (settings.opt("version") != 2 || hy.opt("version") != 2) invalid()
            val port = settings.opt("port") as? Int ?: invalid()
            val options=listOf("serverName" to "sni","pinnedPeerCertSha256" to "pinSHA256","verifyPeerCertByName" to "vcn")
                .filter { tls.has(it.first) }.associate { it.second to string(tls,it.first) }.toMutableMap()
            if(stream.has("finalmask")) {
                val mask=stream.getJSONObject("finalmask")
                fields(mask,setOf("udp","quicParams"))
                if(mask.has("udp")){
                    val entry=one(mask,"udp")
                    fields(entry,setOf("type","settings"))
                    if(string(entry,"type")!="salamander") invalid()
                    val settingsMask=entry.getJSONObject("settings")
                    fields(settingsMask,setOf("password","packetSize"))
                    options["obfs-password"]=string(settingsMask,"password")
                    options["obfs"]="salamander"
                    if(settingsMask.has("packetSize")) {
                        val parts=settingsMask.opt("packetSize").toString().split('-',limit=2)
                        options["obfs"]="gecko"
                        options["minPacketSize"]=parts.first()
                        options["maxPacketSize"]=parts.last()
                    }
                }
                if(mask.has("quicParams")) {
                    val params=mask.getJSONObject("quicParams"); fields(params,setOf("udpHop"))
                    val hop=params.getJSONObject("udpHop");fields(hop,setOf("ports"))
                    options["mport"]=hop.opt("ports").toString()
                }
            }
            return ProxyProfile.hysteria(section,string(outbound,"tag"),string(settings,"address"),port,string(hy,"auth"),options)
        }
        val settings = outbound.optJSONObject("settings") ?: invalid()
        fields(settings, setOf("vnext"))
        val node = one(settings, "vnext")
        fields(node, setOf("address", "port", "users"))
        val user = one(node, "users")
        fields(user, setOf("id", "encryption", "flow", "level", "email"))
        if (user.has("level") && user.opt("level") != 0) invalid()
        val stream = outbound.optJSONObject("streamSettings") ?: invalid()
        val rawType = string(stream, "network", "tcp").lowercase(java.util.Locale.ROOT)
        val type = when (rawType) { "raw" -> "tcp"; "splithttp" -> "xhttp"; else -> rawType }
        val security = string(stream, "security").lowercase(java.util.Locale.ROOT)
        if (type !in setOf("tcp", "ws", "grpc", "xhttp", "httpupgrade") || security !in setOf("tls", "reality", "none")) invalid()
        val transportKey = when (type) {
            "tcp" -> if (stream.has("rawSettings")) "rawSettings" else "tcpSettings"
            "xhttp" -> if (stream.has("splithttpSettings")) "splithttpSettings" else "xhttpSettings"
            "httpupgrade" -> "httpupgradeSettings"
            "ws" -> "wsSettings"
            else -> "grpcSettings"
        }
        fields(stream, setOfNotNull("network", "security", when(security) {"tls" -> "tlsSettings"; "reality" -> "realitySettings"; else -> null}, transportKey))
        val tls = if (security=="none") JSONObject() else stream.optJSONObject(if (security == "tls") "tlsSettings" else "realitySettings") ?: invalid()
        fields(tls, setOf("serverName", "fingerprint", "alpn", "allowInsecure", "pinnedPeerCertSha256", "publicKey", "shortId", "spiderX", "mldsa65Verify", "show"))
        if (tls.has("allowInsecure") && tls.opt("allowInsecure") != false) invalid()
        if (tls.has("show") && tls.opt("show") != false) invalid()
        val query = linkedMapOf("type" to type, "security" to security,
            "encryption" to string(user, "encryption", "none"))
        for ((json, uri) in listOf("pinnedPeerCertSha256" to "pcs", "serverName" to "sni", "fingerprint" to "fp", "publicKey" to "pbk",
                "shortId" to "sid", "spiderX" to "spx", "mldsa65Verify" to "pqv")) {
            if (tls.has(json)) query[uri] = string(tls, json)
        }
        if (user.has("flow")) query["flow"] = string(user, "flow")
        tls.optJSONArray("alpn")?.let { alpn ->
            if (alpn.length() !in 1..3) invalid()
            query["alpn"] = (0 until alpn.length()).map { alpn.opt(it) as? String ?: invalid() }.joinToString(",")
        }
        if (tls.has("alpn") && tls.optJSONArray("alpn") == null) invalid()
        transportKey.let { key ->
            val transport = stream.optJSONObject(key) ?: JSONObject()
            when (type) {
                "tcp" -> {
                    fields(transport, setOf("header"))
                    if (transport.has("header")) {
                        val header = transport.optJSONObject("header") ?: invalid()
                        fields(header, setOf("type"))
                        if (string(header, "type", "none") != "none") invalid()
                    }
                }
                "httpupgrade" -> {
                    fields(transport,setOf("path","host"))
                    query["path"]=string(transport,"path","/")
                    if(transport.has("host")) query["host"]=string(transport,"host")
                }
                "ws" -> {
                    fields(transport, setOf("path", "headers", "host"))
                    query["path"] = string(transport, "path", "/")
                    if (transport.has("host")) query["host"] = string(transport, "host")
                    transport.optJSONObject("headers")?.let { headers ->
                        fields(headers, setOf("Host")); if (headers.has("Host")) {
                            val host = string(headers, "Host")
                            if (query.containsKey("host") && query["host"] != host) invalid()
                            query["host"] = host
                        }
                    }
                    if (transport.has("headers") && transport.optJSONObject("headers") == null) invalid()
                }
                "grpc" -> {
                    fields(transport, setOf("serviceName", "authority", "multiMode"))
                    query["serviceName"] = string(transport, "serviceName")
                    if (transport.has("authority")) query["authority"] = string(transport, "authority")
                    if (transport.has("multiMode") && transport.opt("multiMode") !is Boolean) invalid()
                    query["mode"] = if (transport.optBoolean("multiMode", false)) "multi" else "gun"
                }
                "xhttp" -> {
                    query["path"] = string(transport, "path", "/"); query["mode"] = string(transport, "mode", "auto")
                    if (transport.has("host")) query["host"] = string(transport, "host")
                    val extra = JSONObject(transport.toString()).apply { remove("path"); remove("host"); remove("mode"); remove("xPaddingBytes") }
                    if (extra.length() > 0) query["extra"] = extra.toString()
                    if (transport.has("xPaddingBytes")) {
                        val padding = transport.opt("xPaddingBytes")
                        query["x_padding_bytes"] = when (padding) {
                            is String -> padding
                            is Int -> padding.toString()
                            is Long -> padding.toString()
                            else -> invalid()
                        }
                    }
                }
            }
            if (stream.has(key) && stream.optJSONObject(key) == null) invalid()
        }
        val host = string(node, "address").let { if (it.contains(':')) "[$it]" else it }
        val port = node.opt("port")
        if (port !is Number || port.toDouble() != port.toInt().toDouble()) invalid()
        val encoded = query.entries.joinToString("&") { percent(it.key) + "=" + percent(it.value) }
        return ProxyXHTTPOptions.checked(ProxyProfile.parseTransportURI("vless://${percent(string(user, "id"))}@$host:${port.toInt()}?$encoded#${percent(string(outbound, "tag", section.name))}", section))
    }
    private fun panelOutbound(out: JSONObject, protocol: String, section: ProxyProfile.Section): ProxyProfile {
        val settings = out.getJSONObject("settings")
        val key = if(protocol=="vmess") "vnext" else "servers"
        val node = if(settings.has(key)) {
            fields(settings,setOf(key))
            one(settings,key)
        } else settings
        val host=string(node,"address")
        val port=node.opt("port") as? Int ?: invalid()
        val name=string(out,"tag",host)
        if(protocol=="tuic") {
            if(out.has("streamSettings")) invalid()
            fields(node,setOf("address","port","uuid","password","serverName","alpn","udpRelayMode","congestionControl"))
            val opts=linkedMapOf("sni" to string(node,"serverName",host),
                "udp_relay_mode" to string(node,"udpRelayMode","native"),"congestion_control" to string(node,"congestionControl","bbr"))
            if(node.has("alpn")) {
                val list=node.getJSONArray("alpn")
                if(list.length() !in 1..8) invalid()
                opts["alpn"]=(0 until list.length()).joinToString(","){ list.opt(it) as? String ?: invalid() }
            }
            return PanelLinks.create(protocol,name,host,port,string(node,"uuid"),"",string(node,"password"),opts,section)
        }
        val auth:String
        val cipher:String
        if(protocol=="vmess") {
            fields(node,setOf("address","port","users"))
            val user=one(node,"users")
            fields(user,setOf("id","security","alterId","level","email"))
            if(user.has("alterId") && user.opt("alterId")!=0 || user.has("level") && user.opt("level")!=0) invalid()
            auth=string(user,"id"); cipher=string(user,"security","auto")
        } else {
            fields(node,if(protocol=="trojan") setOf("address","port","password","level","email") else setOf("address","port","password","method","level","email"))
            if(node.has("level") && node.opt("level")!=0) invalid()
            auth=string(node,"password"); cipher=string(node,"method","")
        }
        val original=if(out.has("streamSettings"))out.getJSONObject("streamSettings") else JSONObject()
        val stream=JSONObject(original.toString())
        val security=string(stream,"security","none")
        if(security=="none") {
            if(stream.has("tlsSettings") || stream.has("realitySettings")) invalid()
            stream.put("security","tls").put("tlsSettings",JSONObject())
        }
        val fake=JSONObject().put("address",host).put("port",port)
            .put("users",JSONArray().put(JSONObject().put("id","00000000-0000-4000-8000-000000000001")))
        val transport=fromOutbound(JSONObject().put("tag",name).put("protocol","vless").put("settings",
            JSONObject().put("vnext",JSONArray().put(fake))).put("streamSettings",stream),section)
        val options=LinkedHashMap(transport.options)
        options.remove("encryption")
        options["security"]=security
        return PanelLinks.create(protocol,name,host,port,auth,cipher,"",options,section)
    }
    private fun percent(value: String): String = java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20")
}
