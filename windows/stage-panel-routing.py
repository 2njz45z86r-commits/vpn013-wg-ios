"""Patch the pinned native service only for the explicit, temporary fallback mode."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
def patch(path,old,new):
 p=root/path
 s=p.read_text(encoding="utf-8")
 assert s.count(old)==1,(path,old)
 p.write_text(s.replace(old,new),encoding="utf-8",newline="\n")
patch("manager/ipc_client.go","\n\tGetServiceTargetsMethodType\n)","\n\tGetServiceTargetsMethodType\n\tStartPanelFallbackMethodType\n)")
patch("manager/ipc_server.go","\n\t\tcase InstallR013UpdateMethodType:",'''
        case StartPanelFallbackMethodType:
            var request panelFallbackRequest
            if decoder.Decode(&request)!=nil{return}
            if encoder.Encode(errToString(s.startPanelFallback(request)))!=nil{return}
        case InstallR013UpdateMethodType:''')
patch("manager/install.go","func InstallTunnel(configPath string) error {","func InstallTunnel(configPath string) error {return installTunnel(configPath,\"\",\"\")}\nfunc installTunnel(configPath,temporaryMode,fingerprint string) error {")
patch("manager/install.go",'service, err = m.CreateService(serviceName, path, config, "/tunnelservice", configPath)','args := []string{"/tunnelservice",configPath}\n\tif temporaryMode!=""{args=[]string{temporaryMode,configPath,fingerprint};config.StartType=mgr.StartManual}\n\tservice, err = m.CreateService(serviceName, path, config, args...)')
patch("main.go",'\n\t"github.com/amnezia-vpn/amneziawg-windows-client/manager"','\n\t"github.com/amnezia-vpn/amneziawg-windows-client/manager"\n\t"github.com/amnezia-vpn/amneziawg-windows-client/r013routing"')
patch("main.go",'case "/tunnelservice":','case "/panelfallbackservice", "/panelregionalservice":\n\t\tif len(os.Args)!=4{usage()}\n\t\tif err:=r013routing.SelectPanelFallback(os.Args[1]=="/panelfallbackservice",os.Args[3]);err!=nil{fatal(err)}\n\t\tif err:=tunnel.Run(os.Args[2]);err!=nil{fatal(err)}\n\t\treturn\n\tcase "/tunnelservice":')
service="vendor/github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/service.go"
patch(service,"\tr013routing.Enable()","\tif !r013routing.IsStandardFallback(){r013routing.Enable()}")
patch(service,"\tconfig.DeduplicateNetworkEntries()","\tif err=r013routing.ConfigureStandardFallback(config);err!=nil{serviceError=services.ErrorLoadConfiguration;return}\n\tconfig.DeduplicateNetworkEntries()")
