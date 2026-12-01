$ErrorActionPreference = 'Stop'
if ($env:GITHUB_REPOSITORY -ne '2njz45z86r-commits/vpn013-wg-ios' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:GITHUB_REF_NAME -ne 'qa/windows-ota-1.5.8') { throw 'Requires a disposable Windows release runner' }
$expectedMSI = 'acb768e6ac9872b17687660aee1857093b60d751c513fe58f10b1cf510277d88'
$expectedCommit = '5fff8db58f8ac6b868a114a26872291fc58a89fa'
$env:VPN013_EXPECT_LIVE_MSI = $expectedMSI
$repo = 'https://github.com/2njz45z86r-commits/vpn013-wg-ios'
$oldName = 'VPN013WG-1.5.7-amd64.msi'
$old = Join-Path $env:RUNNER_TEMP $oldName
$client = Join-Path $env:ProgramFiles 'VPN013 WG/VPN013WG.exe'
if (Test-Path -LiteralPath $client) { throw 'Expected an empty runner' }
$proof = Invoke-RestMethod "$repo/releases/download/windows-1.5.8/windows-build-provenance.json"
if ($proof.commit -cne $expectedCommit -or $proof.msiSHA256 -cne $expectedMSI) { throw 'Incorrect public release' }

function Fetch([string]$url, [string]$path, [string]$hash) {
    curl.exe --fail --location --silent --show-error --max-time 120 --output $path $url
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $path).Hash -ine $hash) { throw 'Public artifact hash mismatch' }
}
function Wait-Until([scriptblock]$read, [int]$seconds, [string]$errorMessage) {
    $end = [DateTime]::UtcNow.AddSeconds($seconds)
    do { $value = & $read; if ($value) { return $value }; Start-Sleep -Milliseconds 250 } while ([DateTime]::UtcNow -lt $end)
    throw $errorMessage
}
function Check-Profile([string]$version, [string]$op, [string]$sourceHash) {
    $file = "VPN013WG-$version-windows-source.zip"
    $archive = Join-Path $env:RUNNER_TEMP $file
    Fetch "$repo/releases/download/windows-$version/$file" $archive $sourceHash
    $dir = Join-Path $env:RUNNER_TEMP "upgrade-source-$version"
    Expand-Archive -LiteralPath $archive -DestinationPath $dir
    Push-Location (Join-Path $dir 'vpn013-wg-windows')
    try {
        $pin = (Get-Content -LiteralPath 'release-public-key.txt' -Raw).Trim()
        if ($pin -cne 'a0d080200bc93d55dcf7cee605e64e1d30381d2552cdf90696e29d52b34f26b8') { throw 'Unexpected release verification key' }
        $releaseFlags = "-X github.com/amnezia-vpn/amneziawg-windows-client/r013.UpdatePublicKey=$pin"
        & go run -mod=vendor -ldflags $releaseFlags (Join-Path $env:GITHUB_WORKSPACE 'windows/qa/upgrade-profile.go') $op
        if ($LASTEXITCODE -ne 0) { throw 'Profile did not survive update' }
    } finally { Pop-Location }
}

# Share the verified Win32 control implementation from the release fixture.
# Only compile its constant C# block. Its installation and peer code never runs here.
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $env:GITHUB_WORKSPACE 'windows/overlay/scripts/ci-panel-auto.ps1'),[ref]$tokens,[ref]$errors)
if ($errors) { throw 'Invalid release fixture' }
$blocks = @($ast.FindAll({param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -like '*public static class PanelControls*'},$true))
if ($blocks.Count -ne 1) { throw 'Unable to identify exact control code' }
$extra = @'
public static class UpdateUI {
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr root,IntPtr after,string klass,string name);
    [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr button);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr w,uint message,IntPtr wp,IntPtr lp);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr w);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr w);
    [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr w);
    public static IntPtr Dialog(uint pid) {
        IntPtr w=IntPtr.Zero;
        while((w=FindWindowEx(IntPtr.Zero,w,"#32770","Обновления VPN013"))!=IntPtr.Zero) {
            if(PanelControls.OwnerProcess(w)==pid)return w;
        }
        return IntPtr.Zero;
    }
    public static bool ClickOKWhenReady(IntPtr w) {
        // A Windows MB_OK-only message box can assign IDCANCEL to the
        // visible OK button so that Escape also dismisses it.
        var b=PanelControls.Find(w,"Button","OK");
        if(b==IntPtr.Zero)b=PanelControls.Find(w,"Button","ОК");
        if(b==IntPtr.Zero || !IsWindowVisible(b) || !IsWindowEnabled(b))return false;
        var id=GetDlgCtrlID(b);
        if(id!=1 && id!=2)return false;
        return PostMessage(b,245,IntPtr.Zero,IntPtr.Zero);
    }
}
'@
Add-Type -TypeDefinition ($blocks[0].Value + [Environment]::NewLine + $extra)
function Locate([IntPtr]$parent,[string]$kind,$name) {
    $h = [PanelControls]::Find($parent,$kind,$name)
    if ($h -ne [IntPtr]::Zero) { return $h }
}
function Show-Main {
    $w = Wait-Until {
        $h = [PanelControls]::MainWindow()
        if ($h -ne [IntPtr]::Zero -and (Get-Process -Id ([PanelControls]::OwnerProcess($h)) -ErrorAction SilentlyContinue).Path -ieq $client) { return $h }
    } 45 'Installed app did not open'
    [void][PanelControls]::ShowWindow($w,9)
    return $w
}
function Require-VisibleProfile([IntPtr]$w) {
    $tab = Wait-Until {Locate $w 'SysTabControl32' $null} 15 'Missing native tabs'
    $i = [PanelControls]::Number($tab,0x130b,0,0)
    for ($step=0; $step -lt 4 -and $i -ne 1; $step++) {
        $arrow = if ($i -gt 1) {37} else {39}
        [void][PanelControls]::Number($tab,256,$arrow,0)
        [void][PanelControls]::Number($tab,257,$arrow,0)
        $i = [PanelControls]::Number($tab,0x130b,0,0)
    }
    Wait-Until {
        $l = Locate $w 'ListBox' $null
        if ($l -and [PanelControls]::Number($l,0x018b,0,0) -eq 1) {
            return [PanelControls]::SelectProfile($l,'VPN013-OTA-Fixture')
        }
    } 20 'Actual app must display the original fixture' | Out-Null
}
$env:GOTOOLCHAIN = 'local'
Fetch "$repo/releases/download/windows-1.5.7/$oldName" $old '10499a0817d107899cd2c77df84d54f7b4fef517e30c63bd5747a56c9efa7822'
$install = Start-Process msiexec.exe -ArgumentList @('/i',('"'+$old+'"'),'/qn','/norestart','DO_NOT_LAUNCH=1') -WindowStyle Hidden -Wait -PassThru
if ($install.ExitCode -notin @(0,3010)) { throw 'Released 1.5.7 installation failed' }
$oldExe = (Get-FileHash $client).Hash
Check-Profile '1.5.7' 'old' 'becb22de73dbd576c65b10639d7e1c3461c7d405d2543797e1ce6161b06249c9'
Start-Process $client -WindowStyle Hidden
$w = Show-Main
Require-VisibleProfile $w
$ownerID = [PanelControls]::OwnerProcess($w)
$button = Wait-Until {Locate $w 'Button' 'Обновить'} 10 'Missing normal update action'
if ([PanelControls]::Number($button,245,0,0) -eq -1) { throw 'Normal update action failed' }
$asked = $false
$retry = [DateTime]::UtcNow.AddSeconds(12)
$dialog = Wait-Until {
    $d = [UpdateUI]::Dialog($ownerID)
    if ($d -ne [IntPtr]::Zero) { return $d }
    if (-not $script:asked -and [DateTime]::UtcNow -ge $retry -and (Locate $w 'Button' 'Установить обновление')) {
        # A simultaneous background release check can consume the first click.
        $script:asked = $true
        [void][PanelControls]::Number($button,245,0,0)
    }
} 100 'The previous app did not show its update check result'
Wait-Until { [UpdateUI]::ClickOKWhenReady($dialog) } 15 'The result dialog did not create its OK button' | Out-Null
Wait-Until { -not [UpdateUI]::IsWindow($dialog) } 15 'The result dialog did not dismiss' | Out-Null
$offer = 'Доступно обновление 1.5.8. Профили и привязки к заявкам сохранятся.'
Wait-Until { (Locate $w 'Static' $offer) -or (Locate $w '\o/ Walk_Static_Class \o/' $offer) } 10 'The actual UI did not offer 1.5.8' | Out-Null
$installButton = Wait-Until {Locate $w 'Button' 'Установить обновление'} 10 'Missing normal install action'
Write-Output '1.5.7 offered the verified live release while showing the original saved profile'
if ([PanelControls]::Number($installButton,245,0,0) -eq -1) { throw 'Normal Install action failed' }
Wait-Until {try { (Get-FileHash -LiteralPath $client -ErrorAction Stop).Hash -ieq $proof.exeSHA256 } catch { $false }} 180 '1.5.7 service did not install the verified successor' | Out-Null
if ($oldExe -ieq $proof.exeSHA256) { throw 'Old and new EXE hashes must differ' }
Wait-Until { -not (Get-Process -Id $ownerID -ErrorAction SilentlyContinue) } 50 'Previous GUI still running' | Out-Null
Check-Profile '1.5.8' 'new' $proof.sourceSHA256
Start-Process $client -WindowStyle Hidden
$next = Show-Main
Require-VisibleProfile $next
if (Get-Service 'VPN013WGTunnel$*' -ErrorAction SilentlyContinue) { throw 'The idle update unexpectedly opened a tunnel' }
[ordered]@{
    from='1.5.7';to='1.5.8';offeredByShippedUI=$true;actualInstallButton=$true
    bothGUIsShowProfile=$true;protectedProfileDecrypts=$true;previousIDAndCipherPreserved=$true
    installedExeSHA256=$proof.exeSHA256;sha256=$proof.msiSHA256;customerDataUsed=$false
} | ConvertTo-Json | Set-Content (Join-Path $env:RUNNER_TEMP 'verified-public-update.json')
Write-Output 'The released Windows UI updated by its own service and retained the readable fixture.'
