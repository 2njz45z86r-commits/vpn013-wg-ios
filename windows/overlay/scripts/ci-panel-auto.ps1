$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne '2njz45z86r-commits/vpn013-wg-ios') {
    throw 'Panel system test requires the disposable release runner'
}
$fixture = Join-Path $env:RUNNER_TEMP ('vpn013-auto-' + [Guid]::NewGuid().ToString('N'))
$installRoot = Join-Path $env:ProgramFiles 'VPN013 WG'
$client = Join-Path $installRoot 'VPN013WG.exe'
$peer = Join-Path $fixture 'wg-peer.exe'
$test = Join-Path $fixture 'proxy-peer.exe'
$projectRoot = Split-Path $PSScriptRoot
$go = Join-Path $projectRoot '.deps/go/bin/go.exe'
$env:VPN013_AUTO_FIXTURE_DIR = $fixture
New-Item -ItemType Directory -Path $fixture | Out-Null
$runnerSID=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $fixture /inheritance:r /grant:r ("*"+$runnerSID+':(OI)(CI)F') '*S-1-5-18:(OI)(CI)F' | Out-Null
if($LASTEXITCODE) {throw 'Could not restrict fixture to the current user and SYSTEM'}
if (Get-Service -Name 'VPN013WGTunnel$*' -ErrorAction SilentlyContinue) {throw 'Expected empty test runner'}
$source = Join-Path $fixture 'ci-panel-peer.go'
python "$env:GITHUB_WORKSPACE/windows/prepare-auto-fixture.py" "$PSScriptRoot/ci-vpn-smoke.go" $source
if ($LASTEXITCODE) {throw 'Prepare native fixture failed'}
& $go build -mod=vendor -o $peer $source
if ($LASTEXITCODE) {throw 'Build native fixture failed'}
& $go test -mod=vendor -c -o $test ./r013vless
if ($LASTEXITCODE) {throw 'Build proxy fixture failed'}
$zip = Join-Path $fixture 'peer.zip'
curl.exe --fail --location --silent --show-error --max-time 180 --output $zip 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip'
if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $zip).Hash -ne '1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d') {throw 'Official peer verification failed'}
Expand-Archive -LiteralPath $zip -DestinationPath "$fixture/official"
$env:VPN013_TEST_PEER = Join-Path $fixture 'official/xray.exe'

function Wait-For([scriptblock]$Condition, [int]$Seconds, [string]$Failure) {
    $end = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $value = & $Condition
        if ($value) {return $value}
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $end)
    throw $Failure
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PanelControls {
    private delegate bool EnumCallback(IntPtr window, IntPtr state);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr root, EnumCallback callback, IntPtr state);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern IntPtr FindWindow(string className,string title);
    public static IntPtr MainWindow() {return FindWindow("VPN013 WG UI - Manage Tunnels",null);}
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetClassName(IntPtr w,StringBuilder name,int n);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr w);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr w,out uint process);
    public static uint OwnerProcess(IntPtr w) {uint process; GetWindowThreadProcessId(w,out process); return process;}
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr w,int command);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr w);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern IntPtr SendMessageTimeout(IntPtr w,uint msg,IntPtr wp,IntPtr lp,uint flags,uint timeout,out IntPtr result);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern IntPtr SendMessageTimeout(IntPtr w,uint msg,IntPtr wp,StringBuilder text,uint flags,uint timeout,out IntPtr result);
    [DllImport("user32.dll",EntryPoint="SendMessageTimeoutW",CharSet=CharSet.Unicode)] private static extern IntPtr SetInput(IntPtr w,uint msg,IntPtr wp,string text,uint flags,uint timeout,out IntPtr result);
    public static bool Fill(IntPtr w,string value) {IntPtr result;return SetInput(w,0x000c,IntPtr.Zero,value,2,1000,out result)!=IntPtr.Zero && result!=IntPtr.Zero;}
    public static long Number(IntPtr w,uint msg,long wp,long lp) {
        IntPtr result;
        if(SendMessageTimeout(w,msg,(IntPtr)wp,(IntPtr)lp,2,1000,out result)==IntPtr.Zero) return -1;
        return result.ToInt64();
    }
    private static string Text(IntPtr w,uint msg,long wp,int capacity) {
        var text=new StringBuilder(capacity); IntPtr result;
        return SendMessageTimeout(w,msg,(IntPtr)wp,text,2,1000,out result)!=IntPtr.Zero ? text.ToString() : "";
    }
    public static IntPtr Find(IntPtr root,string kind,string caption) {
        IntPtr found=IntPtr.Zero;
        EnumChildWindows(root,(w,s)=>{
            if(!IsWindowVisible(w)) return true;
            var name=new StringBuilder(160); GetClassName(w,name,name.Capacity);
            if(!String.Equals(name.ToString(),kind,StringComparison.OrdinalIgnoreCase)) return true;
            if(!String.IsNullOrEmpty(caption) && Text(w,0x000D,256,256)!=caption) return true;
            found=w; return false;
        },IntPtr.Zero);
        return found;
    }
    public static bool SelectProfile(IntPtr box,string label) {
        long count=Number(box,0x018B,0,0); // LB_GETCOUNT
        for(int i=0;i<count && i<100;i++) {
            long length=Number(box,0x018A,i,0); // LB_GETTEXTLEN
            if(length<0 || length>255 || Text(box,0x0189,i,(int)length+1)!=label) continue;
            return Number(box,0x0185,1,i)!=-1 && Number(box,0x0187,i,0)>0; // LB_SETSEL / LB_GETSEL
        }
        return false;
    }
}
'@
function Find-Control($root,[string]$kind,$name) {
    $item = [PanelControls]::Find($root,$kind,$name)
    if ($item -ne [IntPtr]::Zero) {return $item}
}
function Invoke-Button($root,[string]$name) {
    $element = Wait-For {Find-Control $root 'Button' $name} 12 "UI button missing: $name"
    if ([PanelControls]::Number($element,0x00F5,0,0) -eq -1) {throw 'Button click was not delivered'}
}
function Read-FixtureDigest {
    # The installed manager writes profiles readable only by SYSTEM. Compare
    # the ciphertext under the same identity and return only its SHA-256.
    $job = 'VPN013FixtureDigest-' + [Guid]::NewGuid().ToString('N')
    $name = $job + '.sha256'
    $report = Join-Path "$installRoot/Data" $name
    $scriptText = @'
$ErrorActionPreference = 'Stop'
$directory = Join-Path $env:ProgramFiles 'VPN013 WG/Data'
$source = Join-Path $directory 'Configurations/R013CISmoke.conf.dpapi'
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $source).Hash
[IO.File]::WriteAllText((Join-Path $directory '__REPORT__'), $sha)
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($scriptText.Replace('__REPORT__',$name)))
    $powershell = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $action = New-ScheduledTaskAction -Execute $powershell -Argument ("-NoLogo -NoProfile -NonInteractive -EncodedCommand " + $encoded)
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $job -Action $action -Principal $principal -ErrorAction Stop | Out-Null
    try {
        Start-ScheduledTask -TaskName $job
        return (Wait-For {if (Test-Path -LiteralPath $report) {
            $digest = [IO.File]::ReadAllText($report)
            if ($digest -match '^[0-9A-Fa-f]{64}$') {return $digest}
        }} 20 'SYSTEM did not return the protected fixture digest')
    } finally {
        Unregister-ScheduledTask -TaskName $job -Confirm:$false
        if (Test-Path -LiteralPath $report) {Remove-Item -LiteralPath $report}
    }
}
$wg = Start-Process $peer -PassThru -WindowStyle Hidden
$proxy = Start-Process $test -ArgumentList '-test.run=^TestDisposableWindowsTunnel$/^vless$','-test.timeout=5m' -PassThru -WindowStyle Hidden
try {
    Wait-For { (Test-Path "$fixture/wg-ready") -and (Test-Path "$fixture/vless-ready.json") } 24 'Fixture startup failed' | Out-Null
    Start-Process -FilePath $client -WindowStyle Hidden
    $window = Wait-For { $h=[PanelControls]::MainWindow(); if ($h -ne [IntPtr]::Zero) {return $h} } 45 'Installed GUI did not open on runner desktop'
    $owner=Get-Process -Id ([PanelControls]::OwnerProcess($window))
    if ($owner.Path -ine $client -or (Get-FileHash $client).Hash -ne (Get-FileHash (Join-Path $projectRoot 'amd64/VPN013WG.exe')).Hash) {throw 'Window does not belong to the exact installed candidate'}
    [void][PanelControls]::ShowWindow($window,9) # SW_RESTORE
    [void][PanelControls]::SetForegroundWindow($window)
    $confDir = Join-Path $installRoot 'Data/Configurations'
    Wait-For {Test-Path -LiteralPath $confDir} 15 'Native vault missing' | Out-Null
    # The installed manager ingests the fixture through its normal Windows
    # migration watcher and encrypts it under the service account.
    Copy-Item -LiteralPath "$fixture/R013CISmoke.conf" -Destination $confDir
    $encrypted = Join-Path $confDir 'R013CISmoke.conf.dpapi'
    Wait-For {Test-Path -LiteralPath $encrypted} 15 'Protected native profile missing' | Out-Null
    $digestBefore = Read-FixtureDigest
    Write-Output 'Installed GUI and SYSTEM-owned encrypted AWG fixture are ready'
    # Walk hosts the native SysTabControl32 inside a custom widget. Its tab
    # items are not exposed by UI Automation on the hosted Windows desktop.
    $caption = 'Авто · переключать профиль при потере связи'
    $tab = Wait-For {Find-Control $window 'SysTabControl32' $null} 15 'Native tab control missing'
    if (-not (Find-Control $window 'Button' $caption)) {
        $count=[PanelControls]::Number($tab,0x1304,0,0) # TCM_GETITEMCOUNT
        Write-Output ("Installed tab count: " + $count)
        # A fresh instance can raise its most recent tab. Native arrow keys
        # stop at both ends, so explicitly return to the first tab before
        # traversing the pages as a user would with the keyboard.
        for($i=0;$i -lt $count -and [PanelControls]::Number($tab,0x130b,0,0) -gt 0;$i++) {
            [void][PanelControls]::Number($tab,0x100,0x25,0)
            [void][PanelControls]::Number($tab,0x101,0x25,0)
        }
        for($i=0;$i -lt $count;$i++) {
            if (Find-Control $window 'Button' $caption) {break}
            [void][PanelControls]::Number($tab,0x100,0x27,0)
            [void][PanelControls]::Number($tab,0x101,0x27,0)
            Start-Sleep -Milliseconds 180
        }
    }
    Write-Output ("Installed selected tab index: " + [PanelControls]::Number($tab,0x130b,0,0))
    $auto=Wait-For {Find-Control $window 'Button' $caption} 10 'Visible VPN013 Auto checkbox missing'
    $list=Wait-For {Find-Control $window 'ListBox' $null} 10 'VLESS profile list missing'
    $edit=Wait-For {Find-Control $window 'Edit' $null} 10 'VLESS import field missing'
    $file=Join-Path $fixture 'local-peer-input'
    try {
        if (-not [PanelControls]::Fill($edit,[IO.File]::ReadAllText($file))) {throw 'Could not enter the fixture in the import field'}
        Invoke-Button $window 'Добавить профиль или подписку'
    } finally {Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue}
    Wait-For {[PanelControls]::SelectProfile($list,'Local')} 10 'Saved VLESS profile missing' | Out-Null
    if ([PanelControls]::Number($auto,0x00F0,0,0) -ne 1) {Invoke-Button $window $caption}
    Wait-For {[PanelControls]::Number($auto,0x00F0,0,0) -eq 1} 5 'Auto checkbox did not turn on' | Out-Null
    Write-Output 'Normal installed UI selected the fixture profile and enabled automatic fallback'
    Invoke-Button $window 'Подключить'
    $challenge = Get-Content -LiteralPath "$fixture/vless-ready.json" -Raw | ConvertFrom-Json
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $http = [Net.Http.HttpClient]::new($handler)
    $http.Timeout = [TimeSpan]::FromSeconds(3)
    try {
        Wait-For {try {$http.GetStringAsync("http://$($challenge.destination)/nonce").GetAwaiter().GetResult() -ceq $challenge.nonce} catch {$false}} 28 'Working VLESS traffic not observed' | Out-Null
    } finally {$http.Dispose()}
    Write-Output 'Installed GUI returned the VLESS TCP payload'
    [IO.File]::WriteAllText("$fixture/check-vless-health",'')
    Wait-For {Test-Path -LiteralPath "$fixture/vless-health-ok"} 25 'Production TLS probe did not pass through the working VLESS adapter' | Out-Null
    Write-Output 'Working VLESS passed the production TLS probe on its own adapter'
    [IO.File]::WriteAllText("$fixture/drop-vless",'')
    Wait-For {$proxy.HasExited} 5 'Failed to stop VLESS peer' | Out-Null
    if ($proxy.ExitCode -ne 0) {throw 'Fixture stopped unexpectedly'}
    $adapter = Get-NetAdapter -Name 'VPN013-VLESS' -ErrorAction Stop
    if ($adapter.Status -ne 'Up') {throw 'VLESS TUN was not up when traffic failed'}
    # No UI input is sent until the application has initiated the AWG service.
    Wait-For {(Get-Service -Name 'VPN013WGTunnel$R013CISmoke' -ErrorAction SilentlyContinue).Status -eq 'Running'} 105 'App did not switch automatically to AmneziaWG' | Out-Null
    # SCM reports Running before Windows finishes assigning the tunnel's
    # addresses and routes. The benchmark host only answers inside this peer.
    $target = [Net.IPAddress]::Parse('198.18.47.98')
    $nativeAdapter = 'VPN013-R013CISmoke'
    $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    Wait-For {
        $address=Get-NetIPAddress -InterfaceAlias $nativeAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $address | Where-Object { $_.IPAddress -eq '10.13.99.2' -and $_.AddressState -eq 'Preferred' }
    } 35 'AWG service started but its IPv4 address did not become ready' | Out-Null
    Write-Output 'Fallback started its selected AWG adapter and assigned the fixture address'
    Wait-For {
        $route=Find-NetRoute -RemoteIPAddress $target.IPAddressToString -ErrorAction SilentlyContinue
        $route | Where-Object InterfaceAlias -eq $nativeAdapter
    } 20 'Windows did not select the AWG interface for the benchmark destination' | Out-Null
    Wait-For {
        $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
        try {
            $udp.Client.ReceiveTimeout=1000
            $udp.Connect($target,33871)
            [void]$udp.Send($nonce,$nonce.Length)
            $from=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $answer=$udp.Receive([ref]$from)
            $from.Address.Equals($target) -and $from.Port -eq 33871 -and [Convert]::ToBase64String($answer) -ceq [Convert]::ToBase64String($nonce)
        } catch { $false } finally { $udp.Dispose() }
    } 22 'AWG did not return the application payload' | Out-Null
    Write-Output 'The normal Windows route returned the application UDP challenge through AWG'
    $stats = & "$installRoot/awg.exe" show R013CISmoke latest-handshakes
    $stamp = [long](($stats | Select-Object -First 1) -split '\s+')[-1]
    if ($LASTEXITCODE -or $stamp -lt [DateTimeOffset]::UtcNow.AddMinutes(-2).ToUnixTimeSeconds()) {throw 'Fresh AWG handshake missing'}
    Invoke-Button $window 'Отключить'
    Wait-For { -not (Get-Service -Name 'VPN013WGTunnel$R013CISmoke' -ErrorAction SilentlyContinue) } 20 'Manual Stop failed' | Out-Null
    Start-Sleep -Seconds 26
    if ((Get-NetAdapter -Name 'VPN013-VLESS' -ErrorAction SilentlyContinue).Status -eq 'Up' -or (Get-Service -Name 'VPN013WGTunnel$R013CISmoke' -ErrorAction SilentlyContinue)) {throw 'VPN restarted after manual Stop'}
    if ((Read-FixtureDigest) -ne $digestBefore) {throw 'Automatic fallback changed saved native profile'}
    [ordered]@{vlessTCPNonce=$true;verifiedTLSProbeBeforeFailure=$true;stillUpAfterPeerFailure=$true;productionGUIAutoSwitched=$true;obfuscatedAWGHandshake=$true;awgUDPNonce=$true;manualStop=$true;noRestartAfter26s=$true;encryptedProfilePreserved=$true;customerDataUsed=$false} | ConvertTo-Json | Set-Content -LiteralPath "$env:RUNNER_TEMP/r013-panel-auto.json"
    Write-Output 'PASS: installed Windows UI switched a broken VLESS tunnel to AmneziaWG, passed data, honored manual Stop and preserved the profile'
} finally {
    [IO.File]::WriteAllText("$fixture/drop-vless",'')
    [IO.File]::WriteAllText("$fixture/stop-wg",'')
    foreach ($process in @($proxy,$wg)) { if (-not $process.WaitForExit(3500)) {$process.Kill()} }
    if (Get-Service -Name 'VPN013WGTunnel$R013CISmoke' -ErrorAction SilentlyContinue) {
        sc.exe stop 'VPN013WGTunnel$R013CISmoke' | Out-Null
        sc.exe delete 'VPN013WGTunnel$R013CISmoke' | Out-Null
    }
    $service = Get-Service -Name VPN013WGManager -ErrorAction SilentlyContinue
    if ($service) {Stop-Service -InputObject $service -Force}
    Remove-Item Env:VPN013_AUTO_FIXTURE_DIR
}
