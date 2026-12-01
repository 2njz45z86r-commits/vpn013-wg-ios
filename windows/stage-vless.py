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
    for name in ("main.go","go.mod","go.sum","LICENSE-Xray"):
        helper.mkdir(exist_ok=True)
        shutil.copyfile(repo/"windows"/"vless-core"/name,helper/name)
    window=target/"ui"/"managewindow.go"
    patch(window,"\tlogPage          *LogPage","\tvlessPage        *vlessPage\n\tlogPage          *LogPage")
    patch(window,"\tif mtw.logPage, err = NewLogPage();", "\tif mtw.vlessPage, err = addVlessPage(mtw); err != nil { return nil, err }\n\tif mtw.logPage, err = NewLogPage();")
    patch(window,"func (mtw *ManageTunnelsWindow) Dispose() {","func (mtw *ManageTunnelsWindow) Dispose() {\n\tif mtw.vlessPage != nil { mtw.vlessPage.disposed=true; if mtw.vlessPage.session!=nil { mtw.vlessPage.session.Stop() } }")
    patch(window,"\n\t\tmtw.updateProgressIndicator(globalState)","\n\t\tif mtw.vlessPage!=nil && mtw.vlessPage.session!=nil && globalState!=manager.TunnelStopped { mtw.vlessPage.session.Stop() }\n\t\tmtw.updateProgressIndicator(globalState)")
    notices=target/"scripts"/"prepare-notices.ps1"
    before='[System.IO.File]::WriteAllText((Join-Path $projectRoot'
    patch(notices,before,"$parts.Add([System.IO.File]::ReadAllText((Join-Path $projectRoot 'vless-core/LICENSE-Xray')))\\n".replace("\\n","\n")+before)
    build=target/"scripts"/"build-r013.ps1"
    anchor="$versionSource = Get-Content -LiteralPath version\\version.go -Raw"
    patch(build,anchor,'& "$PSScriptRoot/prepare-vless-core.ps1"\n'+anchor)
if __name__=="__main__":
    stage(Path(sys.argv[1]),Path(sys.argv[2]))
