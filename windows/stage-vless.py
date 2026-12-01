from pathlib import Path
import shutil
import sys
def patch(path, before, after):
    text=path.read_text(encoding="utf-8")
    if text.count(before)!=1:
        raise RuntimeError("Unexpected build source in "+path.name)
    path.write_text(text.replace(before,after),encoding="utf-8",newline="\n")

def stage(repo, target):
    helper=target/"vless-core"
    for name in ("main.go","go.mod","go.sum","LICENSE-Xray","r013tuic_client.go","r013tuic_config.go","r013tuic_packet.go","r013tuic_settings.pb.go","r013tuic_settings.proto"):
        helper.mkdir(exist_ok=True)
        shutil.copyfile(repo/"windows"/"vless-core"/name,helper/name)
    for file,action,replacement in (
        ("r013_power.go","c.powerBusy = true","setNativeIntent(name,start)\n\tc.powerBusy = true"),
        ("tray.go","tclosure.Toggle()","manualToggle(&tclosure)"),
        ("confview.go","cv.tunnel.Toggle()","manualToggle(cv.tunnel)"),
        ("tunnelspage.go","tp.listView.CurrentTunnel().Toggle()","manualToggle(tp.listView.CurrentTunnel())"),
        ("tunnelspage.go","priorState, err := tunnel.State()","priorState, err := tunnel.State()\n\t\t\tsetNativeIntent(tunnel.Name,err == nil && (priorState == manager.TunnelStarting || priorState == manager.TunnelStarted))"),
    ):
        patch(target/"ui"/file,action,replacement)
    import subprocess
    subprocess.run([sys.executable,str(repo/"windows/stage-panel-routing.py"),str(target)],check=True)
    window=target/"ui"/"managewindow.go"
    # The VLESS page changes both the normal number of tabs and the position
    # of the optional updater. Select the actual page when one exists.
    patch(window,"if mtw.tabs.Pages().Len() != 3 {","if mtw.updatePage == nil {")
    patch(window,"if mtw.tabs.Pages().Len() == 3 {\n\t\t\tmtw.tabs.SetCurrentIndex(2)",
          "if mtw.updatePage != nil {\n\t\t\tmtw.tabs.SetCurrentIndex(mtw.tabs.Pages().Index(mtw.updatePage.TabPage))")
    patch(target/"ui"/"tray.go","tray.mtw.tabs.SetCurrentIndex(2)",
          "if p := tray.mtw.updatePage; p != nil {\n\t\t\ttray.mtw.tabs.SetCurrentIndex(tray.mtw.tabs.Pages().Index(p.TabPage))\n\t\t}")
    patch(window,"\tlogPage          *LogPage","\tvlessPage        *vlessPage\n\tlogPage          *LogPage")
    patch(window,"\tif mtw.logPage, err = NewLogPage();", "\tif mtw.vlessPage, err = addVlessPage(mtw); err != nil { return nil, err }\n\tif mtw.logPage, err = NewLogPage();")
    patch(window,"func (mtw *ManageTunnelsWindow) Dispose() {","func (mtw *ManageTunnelsWindow) Dispose() {\n\tif mtw.vlessPage != nil { mtw.vlessPage.disposeAuto(); if mtw.vlessPage.session!=nil { mtw.vlessPage.session.Stop() } }")
    patch(window,"\n\t\tmtw.updateProgressIndicator(globalState)","\n\t\tif mtw.vlessPage!=nil && mtw.vlessPage.session!=nil && globalState!=manager.TunnelStopped { mtw.vlessPage.session.Stop() }\n\t\tmtw.updateProgressIndicator(globalState)")
    notices=target/"scripts"/"prepare-notices.ps1"
    before='[System.IO.File]::WriteAllText((Join-Path $projectRoot'
    patch(notices,before,"$parts.Add([System.IO.File]::ReadAllText((Join-Path $projectRoot 'vless-core/LICENSE-Xray')))\\n".replace("\\n","\n")+before)
    build=target/"scripts"/"build-r013.ps1"
    anchor="$versionSource = Get-Content -LiteralPath version\\version.go -Raw"
    patch(build,anchor,'& "$PSScriptRoot/prepare-vless-core.ps1"\n'+anchor)
if __name__=="__main__":
    stage(Path(sys.argv[1]),Path(sys.argv[2]))
