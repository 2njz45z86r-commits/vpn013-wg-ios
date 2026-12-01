"""Create the test peer variant from the same pinned native AmneziaWG fixture."""
from pathlib import Path
import sys

source, destination = map(Path, sys.argv[1:])
text = source.read_text(encoding="utf-8")

def change(before, after):
    global text
    if text.count(before) != 1:
        raise ValueError("Unexpected native fixture source")
    text = text.replace(before, after)

change("packet := buffer[offset:]", """packet := buffer[offset:]
        if len(packet)>=28 && packet[0]==0x45 && packet[9]==17 &&
           net.IP(packet[16:20]).Equal(net.IPv4(198,18,47,98)) &&
           binary.BigEndian.Uint16(packet[22:24])==33871 {
            reply:=append([]byte(nil),packet...)
            copy(reply[12:16],packet[16:20]);copy(reply[16:20],packet[12:16])
            copy(reply[20:22],packet[22:24]);copy(reply[22:24],packet[20:22])
            reply[26],reply[27]=0,0
            reply[10],reply[11]=0,0
            binary.BigEndian.PutUint16(reply[10:12],checksum(reply[:20]))
            select {case d.packets<-reply: case <-d.done:return 0,io.EOF}
            continue
        }""")
marker = "if err = os.WriteFile(config, []byte(contents), 0600); err != nil {"
change(marker, """dir:=os.Getenv("VPN013_AUTO_FIXTURE_DIR")
    if dir=="" {return errors.New("missing isolated fixture directory")}
    contents=strings.Replace(contents,"AllowedIPs = 10.13.99.1/32","AllowedIPs = 0.0.0.0/0, ::/0",1)
    contents=strings.Replace(contents,"Address = 10.13.99.2/32","Address = 10.13.99.2/32, fd13:1299::2/128\\nDNS = 1.1.1.1, 2606:4700:4700::1111",1)
    config=filepath.Join(dir,"R013CISmoke.conf")
    """+marker)
anchor = 'defer exec.Command(client, "/uninstalltunnelservice", "R013CISmoke").Run()'
change(anchor, """if err:=os.WriteFile(filepath.Join(dir,"wg-ready"),nil,0600);err!=nil{return err}
    for until:=time.Now().Add(5*time.Minute); time.Now().Before(until); {
        if _,err:=os.Stat(filepath.Join(dir,"stop-wg"));err==nil{return nil}
        time.Sleep(100*time.Millisecond)
    }
    return errors.New("AWG fixture deadline")
    """+anchor)
destination.write_text(text, encoding="utf-8", newline="\n")
