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
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$descendants = [Windows.Automation.TreeScope]::Descendants
function Named($root, [string]$name) {
    $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty, $name)
    return $root.FindFirst($descendants, $condition)
}
function Select-Item($root, [string]$name) {
    $element = Wait-For {Named $root $name} 12 "UI choice missing: $name"
    $element.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
}
function Invoke-Button($root,[string]$name) {
    $element = Wait-For {Named $root $name} 12 "UI button missing: $name"
    $element.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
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
    $root = [Windows.Automation.AutomationElement]::RootElement
    $windowMatch = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ClassNameProperty, 'VPN013 WG UI - Manage Tunnels')
    $window = Wait-For { $root.FindFirst([Windows.Automation.TreeScope]::Children, $windowMatch) } 45 'Installed GUI did not open on runner desktop'
    $confDir = Join-Path $installRoot 'Data/Configurations'
    Wait-For {Test-Path -LiteralPath $confDir} 15 'Native vault missing' | Out-Null
    # The installed manager ingests the fixture through its normal Windows
    # migration watcher and encrypts it under the service account.
    Copy-Item -LiteralPath "$fixture/R013CISmoke.conf" -Destination $confDir
    $encrypted = Join-Path $confDir 'R013CISmoke.conf.dpapi'
    Wait-For {Test-Path -LiteralPath $encrypted} 15 'Protected native profile missing' | Out-Null
    $digestBefore = Read-FixtureDigest
    Select-Item $window 'VLESS'
    Select-Item $window 'Local'
    $auto = Wait-For {Named $window 'Авто · переключать профиль при потере связи'} 10 'Auto control missing'
    $toggle = $auto.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern)
    if ($toggle.Current.ToggleState -eq [Windows.Automation.ToggleState]::Off) {$toggle.Toggle()}
    Invoke-Button $window 'Подключить'
    $challenge = Get-Content -LiteralPath "$fixture/vless-ready.json" -Raw | ConvertFrom-Json
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $http = [Net.Http.HttpClient]::new($handler)
    $http.Timeout = [TimeSpan]::FromSeconds(3)
    try {
        Wait-For {try {$http.GetStringAsync("http://$($challenge.destination)/nonce").GetAwaiter().GetResult() -ceq $challenge.nonce} catch {$false}} 28 'Working VLESS traffic not observed' | Out-Null
    } finally {$http.Dispose()}
    [IO.File]::WriteAllText("$fixture/check-vless-health",'')
    Wait-For {Test-Path -LiteralPath "$fixture/vless-health-ok"} 25 'Production TLS probe did not pass through the working VLESS adapter' | Out-Null
    [IO.File]::WriteAllText("$fixture/drop-vless",'')
    Wait-For {$proxy.HasExited} 5 'Failed to stop VLESS peer' | Out-Null
    if ($proxy.ExitCode -ne 0) {throw 'Fixture stopped unexpectedly'}
    $adapter = Get-NetAdapter -Name 'VPN013-VLESS' -ErrorAction Stop
    if ($adapter.Status -ne 'Up') {throw 'VLESS TUN was not up when traffic failed'}
    # No UI input is sent until the application has initiated the AWG service.
    Wait-For {(Get-Service -Name 'VPN013WGTunnel$R013CISmoke' -ErrorAction SilentlyContinue).Status -eq 'Running'} 105 'App did not switch automatically to AmneziaWG' | Out-Null
    $udp = New-Object Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 900
        $udp.Connect('10.13.99.1',33871)
        $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
        Wait-For {
            try {
                [void]$udp.Send($nonce,$nonce.Length)
                $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
                $answer = $udp.Receive([ref]$from)
                $from.Address.ToString() -eq '10.13.99.1' -and [Convert]::ToBase64String($answer) -ceq [Convert]::ToBase64String($nonce)
            } catch {$false}
        } 16 'AWG did not return the application payload' | Out-Null
    } finally {$udp.Dispose()}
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
