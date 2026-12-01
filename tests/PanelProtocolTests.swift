// SPDX-License-Identifier: MIT
import Foundation

@main enum PanelProtocolTests {
    static func main() throws {
        var count = 0
        func check(_ condition: Bool, _ label: String) {
            precondition(condition, label)
            count += 1
        }
        let id = "11b834bf-7faf-4448-90d5-bd2fcb469a84"
        let vmess: [String:Any] = ["v":"2","ps":"VMess","add":"localhost","port":"30402","id":id,"aid":0,"net":"tcp","type":"none","tls":"", "scy":"auto"]
        let vmess64 = try JSONSerialization.data(withJSONObject:vmess).base64EncodedString()
        let ss2022 = Data(repeating:1,count:16).base64EncodedString()
        let profiles = [
            ("hysteria", "hysteria2://test-secret@localhost:30401/?sni=localhost#Hy2"),
            ("vmess","vmess://" + vmess64),
            ("trojan","trojan://test-secret@localhost:30403?security=tls&sni=localhost#Trojan"),
            ("shadowsocks","ss://" + Data("aes-128-gcm:test-secret".utf8).base64EncodedString() + "@localhost:30404#Shadowsocks"),
            ("shadowsocks","ss://2022-blake3-aes-128-gcm:" + ss2022.addingPercentEncoding(withAllowedCharacters:.alphanumerics)! + "@localhost:30405#SS2022"),
            ("vless","vless://" + id + "@localhost:30406?security=tls&sni=localhost#VLESS"),
            ("tuic","tuic://" + id + ":test-secret@localhost:30407?congestion_control=bbr&udp_relay_mode=native&sni=localhost&alpn=h3&allow_insecure=0#TUIC")
        ]
        for (index, item) in profiles.enumerated() {
            let profile = try ProxyProfile.fromURI(item.1,source:.incy)
            let outbound = try profile.outbound()
            check(outbound["protocol"] as? String == item.0,"wire protocol \(item.0)")
            let json = try JSONSerialization.data(withJSONObject:outbound)
            let imported = try ProxyImport.profiles(json,source:.incy)
            check(imported.count == 1 && imported[0].protocolName == item.0,"JSON import \(item.0)")
            let rebuilt = try imported[0].outbound()
            check(NSDictionary(dictionary:rebuilt).isEqual(to:outbound),"round trip \(item.0)")
            let restored = try JSONDecoder().decode(ProxyProfile.self,from:JSONEncoder().encode(profile))
            check(restored == profile,"secure persistence \(item.0)")
            if let i = CommandLine.arguments.firstIndex(of:"--emit"), CommandLine.arguments.indices.contains(i+1) {
                try json.write(to:URL(fileURLWithPath:CommandLine.arguments[i+1]).appendingPathComponent("ios-\(index)-\(item.0).json"))
            }
        }
        for uri in ["hy2://abc@localhost:443?insecure=1","tuic://" + id + ":pw@localhost:443?allow_insecure=1",
                    "ss://2022-blake3-aes-128-gcm:bad@localhost:443", "tuic://" + id + ":pw@localhost:443?udp_relay_mode=anything"] {
            check((try? ProxyProfile.fromURI(uri,source:.happ)) == nil,"reject unsupported/insecure")
        }
        let pin = String(repeating:"ab",count:32)
        let secure = try ProxyProfile.fromURI("hy2://test-secret@localhost?sni=localhost&alpn=h3&fp=chrome&pinSHA256=" + pin + "&obfs=gecko&obfs-password=test-mask&minPacketSize=800&maxPacketSize=1200&mport=4000-4003,4020",source:.happ)
        check(secure.hysteriaOptions?.pins == [pin] && secure.hysteriaOptions?.maximumPacket == 1200, "panel pin and Gecko parameters")
        check(secure.hysteriaOptions?.hopPorts == "4000-4003,4020","panel port range")
        let reconstructed = try ProxyProfile.fromOutbound(secure.outbound(),name:secure.name,source:.happ)
        check(secure.hysteriaOptions == reconstructed.hysteriaOptions, "mask and pins preserved through core JSON")
        check((try? ProxyProfile.fromURI("hy2://p@localhost?pinSHA256=invalid",source:.happ)) == nil,"refuse malformed pin")
        check((try? ProxyProfile.fromURI("hy2://p@localhost?pinSHA256=" + pin + "&insecure=1",source:.happ)) == nil,"explicit insecure rejected even with a pin")
        let names = ["⚡ Авто · минимальный пинг","⚡ Авто · Hysteria 2","⚡ Авто · БС (LTE)"]
        let groupedDocs = try names.enumerated().map { position, name -> [String:Any] in
            var primary = try ProxyProfile.fromURI(profiles[position == 1 ? 0 : 5].1,source:.incy).outbound()
            primary["tag"] = name
            var reserve = primary; reserve["tag"] = "pool-1"
            var other = primary; other["tag"] = "ignore-1"
            return ["remarks":name,"outbounds":[primary,reserve,other],"routing":["balancers":[["tag":"selected","selector":[name,"pool-"]]],
                            "rules":[["network":"tcp,udp","balancerTag":"selected"]]]]
        }
        let groups = try ProxyImport.profiles(JSONSerialization.data(withJSONObject:groupedDocs),source:.incy)
        check(groups.map { $0.name } == names,"three intact independent Auto rows")
        check(groups.map { $0.panelCandidates.count } == [2,2,2],"out-of-group tag excluded")
        check(groups.map { $0.protocolName } == ["vless","hysteria","vless"],"groups use their actual protocols")
        let k = Data(repeating:7,count:32).base64EncodedString()
        let encoded = k.addingPercentEncoding(withAllowedCharacters:.alphanumerics)!
        let wg = try PanelNativeLink.wireguard("wireguard://\(encoded)@localhost:30408?publickey=\(encoded)&address=10.4.0.2%2F32#WireGuard")
        check(wg?.name == "WireGuard" && wg?.config.contains("Address = 10.4.0.2/32") == true,"WG share")
        let awg = try PanelNativeLink.wireguard("vpn://" + Data(("[Interface]\n# Name = AWG\nPrivateKey = "+k+"\n[Peer]\nPublicKey = "+k).utf8).base64EncodedString())
        check(awg?.name == "AWG","AWG share")
        let tg = try PanelNativeLink.telegram("tg://proxy?server=localhost&port=443&secret=" + String(repeating:"ab",count:16))
        check(tg?.host == "proxy","Telegram handoff only")
        if let i = CommandLine.arguments.firstIndex(of:"--groups") {
            let full = try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[i+1]))
            let rows = try ProxyImport.profiles(full,source:.incy)
            print("Panel fixture: \(rows.count) rows")
            check(rows.count == 34 && rows.filter { $0.panelAlternatives != nil }.count == 3,"complete roster without duplicate reserves")
            for (row, test) in zip(rows,[("vless",13),("hysteria",13),("vless",5)]) {
                let members = row.panelCandidates
                check(row.name.contains("Авто") && members.count == test.1 && members.allSatisfy { $0.protocolName == test.0 },"group type and membership")
                check(members.first?.id == row.id && Set(members.map { $0.id }).count == members.count,"stable selectable IDs")
                let restored = try JSONDecoder().decode(ProxyProfile.self,from:JSONEncoder().encode(row))
                check(restored.panelCandidates == members,"restore group")
                print("\(row.name): \(members.count) \(test.0)")
            }
        }
        print("Panel protocol checks: \(count) passed")
    }
}
