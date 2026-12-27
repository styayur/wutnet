#requires -Version 7.2
# Scoped offline doubles, loaded only by windows.tests.ps1.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification='Local Windows provider doubles for synthetic inspection.')]
param()

function New-TestRoute($Index, $Prefix, $Metric, $Gateway = '0.0.0.0') {
    [pscustomobject]@{
        InterfaceIndex=$Index; DestinationPrefix=$Prefix; RouteMetric=$Metric; NextHop=$Gateway
        AddressFamily=if ($Prefix.Contains(':')) { 'IPv6' } else { 'IPv4' }
        State='Alive'; Protocol='NetMgmt'
        ObservedRttMs=if ($Index -eq 7) { 12 } else { 273 } # Different destinations, no overhead estimate.
    }
}

Test-Case 'inspect snapshots physical WLAN, open security, dual stack and Meta routing without side effects' {
    $uplink = [pscustomobject]@{ifIndex=7; Name='Wi-Fi'; InterfaceGuid='wifi'; Status='Up'; InterfaceType=71
        Virtual=$false; HardwareInterface=$true; LinkSpeed='1 Gbps'; InterfaceDescription='802.11ax'}
    $tunnel = [pscustomobject]@{ifIndex=3; Name='Meta'; Status='Up'; InterfaceType=6
        Virtual=$true; HardwareInterface=$false; LinkSpeed='1 Gbps'; InterfaceDescription='Meta Tunnel'}
    $profileLabel = 'WHUT-WLAN'
    $auth = 1
    function Get-NetAdapter { $uplink; $tunnel }
    function Get-NetConnectionProfile { [pscustomobject]@{Name=$profileLabel; InterfaceIndex=7} }
    function Get-WlanConnection { [pscustomobject]@{enabled=$auth -ne 1; auth=$auth; oneX=$auth -ne 1; cipher=if ($auth -ne 1) { 4 } else { 0 }} }
    function Get-NetIPAddress {
        [pscustomobject]@{InterfaceIndex=7;AddressFamily='IPv4';IPAddress='10.93.1.22';PrefixLength=16;AddressState='Preferred'}
        [pscustomobject]@{InterfaceIndex=7;AddressFamily='IPv6';IPAddress='2001:db8::1';PrefixLength=64;AddressState='Tentative'}
    }
    function Get-NetIPInterface {
        [pscustomobject]@{InterfaceIndex=7;AddressFamily='IPv4';InterfaceMetric=30}
        [pscustomobject]@{InterfaceIndex=3;AddressFamily='IPv4';InterfaceMetric=0}
        [pscustomobject]@{InterfaceIndex=7;AddressFamily='IPv6';InterfaceMetric=5}
    }
    function Get-NetRoute {
        New-TestRoute 7 '0.0.0.0/0' 10 '10.93.255.254'
        New-TestRoute 3 '0.0.0.0/0' 0
        New-TestRoute 7 '::/0' 10 'fe80::1'
        New-TestRoute 7 '172.30.21.0/24' 200 '10.93.255.254'
    }
    function Get-DnsClientServerAddress { [pscustomobject]@{InterfaceIndex=7;ServerAddresses=@('192.0.2.53')} }
    function Get-DnsClientCache {
        [pscustomobject]@{Entry='private.example';Data='198.18.0.54'}
        [pscustomobject]@{Entry='other.example';Data='192.0.2.1'}
    }
    function Get-WlanHistory { [pscustomobject]@{windowMinutes=30;status='Empty';sources=@();events=@()} }
    $calls = [Collections.Generic.List[string]]::new()
    foreach ($forbidden in 'Test-Internet','Resolve-DnsName','Invoke-HttpText','Read-Config','Read-ProtectedPassword',
        'Save-Config','Write-Log','Initialize-WhutDataDirectory','Install-WhutScheduledTask','Invoke-WhutLogin','Set-Content','Add-Content') {
        Set-Item -Path "Function:local:$forbidden" -Value { $calls.Add($MyInvocation.MyCommand.Name); throw 'forbidden' }
    }
    $snapshot = Get-LocalInspection
    Assert-Equal $snapshot.schemaVersion 1
    Assert-Equal $snapshot.unavailable.Count 0
    $wifi = $snapshot.interfaces[0]
    Assert-Equal $wifi.network 'WHUT-WLAN'
    Assert-Equal $wifi.addresses[0].prefix '10.93.0.0/16'
    Assert-Equal $wifi.addresses[1].state 'Tentative'
    Assert-Equal $wifi.wlan.security 'Open'
    Assert-Equal $wifi.gateways[0] '10.93.255.254'
    Assert-True $snapshot.virtualPresent
    Assert-True (Test-TunLikeAdapterPresent $snapshot)
    Assert-True (($snapshot.routes | ConvertTo-Json -Depth 6) -notmatch 'RTT|overhead')
    Assert-Equal $snapshot.routes[0].defaults[0].metric 40
    Assert-Equal $snapshot.routes[0].preferredDefault.metric 0
    Assert-Equal $snapshot.routes[0].preferredDefault.owner 'Virtual'
    Assert-Equal $snapshot.routes[0].portalRoute.owner 'Physical'
    Assert-True $snapshot.routes[0].possibleSplit
    Assert-Equal $snapshot.routes[1].preferredDefault.metric 15
    Assert-Equal $wifi.dnsServers[0] '192.0.2.53'
    Assert-Equal $snapshot.dnsCache.addressCount 2
    Assert-True (!$wifi.benchmarkDnsServer -and $snapshot.dnsCache.suspectedFakeIp)
    Assert-True (($snapshot | ConvertTo-Json -Depth 8) -notmatch 'private.example|10\.93\.1\.22|2001:db8::1')
    $profileLabel = 'WHUT-1X'
    $uplink.InterfaceDescription = '802.11n'
    $auth = 6
    $enterprise = (Get-LocalInspection).interfaces[0]
    Assert-Equal $enterprise.network 'WHUT-1X'
    Assert-Equal $enterprise.wlan.security 'WPA2-Enterprise'
    Assert-Equal $enterprise.wlan.cipher 'AES-CCMP'
    Assert-True $enterprise.wlan.oneX
    $auth = 11
    $profileLabel = 'Guest'
    $tunnel.InterfaceDescription = 'WireGuard'
    function Get-DnsClientCache { [pscustomobject]@{Entry='other.example';Data='192.0.2.1'} }
    $other = Get-LocalInspection
    Assert-Equal $other.interfaces[0].wlan.security 'WPA3-Enterprise'
    Assert-Equal $other.interfaces[0].network 'Other'
    Assert-True $other.tunHint
    Assert-Equal $other.dnsCache.suspectedFakeIp $false
    $tunnel.InterfaceDescription = 'Hyper-V Virtual Ethernet'
    $virtual = Get-LocalInspection
    Assert-True ($virtual.virtualPresent -and !$virtual.tunHint)
    function Get-WlanConnection { throw [ComponentModel.Win32Exception]::new(5) }
    function Get-NetConnectionProfile { throw 'denied' }
    function Get-DnsClientCache { throw 'not available' }
    $limited = Get-LocalInspection
    Assert-Equal $limited.interfaces[0].wlan.access 'LOCATION_PERMISSION_DENIED'
    Assert-Equal $limited.interfaces[0].network 'Unknown'
    Assert-Equal $limited.dnsCache.suspectedFakeIp $null
    Assert-True ($limited.unavailable -contains 'cache')
    Assert-Equal (Invoke-InspectCommand) 0
    Assert-Equal $calls.Count 0
}

Test-Case 'unexpected provider shape cannot change diagnose exit or fabricate route evidence' {
    function Get-InspectionData { throw 'unsupported provider shape' }
    function Test-Internet { $true }
    function Test-Path { $false }
    $localView = Get-LocalInspection
    Assert-Equal $localView.unavailable[0] 'snapshot'
    Assert-Equal $localView.routes[0].preferredDefault.owner 'Unknown'
    $text = (Invoke-DiagnoseCommand 6>&1)
    Assert-Equal $text[-1] 0
    Assert-True (($text -join ' ') -match 'does not prove WHUT account authentication')
}

Test-Case 'multiple physical routes, tied and incomplete metrics, split VPN and unknown owners' {
    $interfaces = @([pscustomobject]@{interfaceIndex=1;kind='Physical'},[pscustomobject]@{interfaceIndex=2;kind='Physical'},
        [pscustomobject]@{interfaceIndex=3;kind='Virtual'})
    $metrics = @(foreach ($i in 1,2,3) { [pscustomobject]@{InterfaceIndex=$i;AddressFamily='IPv4';InterfaceMetric=20} })
    $routes = @((New-TestRoute 1 '0.0.0.0/0' 5),(New-TestRoute 2 '0.0.0.0/0' 5))
    Assert-Equal (Get-RouteSummary IPv4 $routes $metrics $interfaces).preferredDefault.owner 'Ambiguous'
    Assert-Equal (Get-RouteSummary IPv4 $routes @($metrics[0]) $interfaces).preferredDefault.owner 'Unknown'
    $routes[1].RouteMetric = 10
    $routes += New-TestRoute 3 '128.0.0.0/1' 999
    $summary = Get-RouteSummary IPv4 $routes $metrics $interfaces
    Assert-Equal $summary.preferredDefault.owner 'Physical'
    Assert-Equal $summary.portalRoute.owner 'Virtual'
    Assert-Equal $summary.portalRoute.prefixLength 1
    Assert-True $summary.possibleSplit
    Assert-Equal (Get-RouteSummary IPv6 $routes $metrics $interfaces).preferredDefault.owner 'Unknown'
    Assert-Equal (Get-RouteSummary IPv4 $routes $metrics @()).preferredDefault.owner 'Unknown'
    function Get-NetIPConfiguration { [pscustomobject]@{IPv4Address=@([pscustomobject]@{IPAddress='198.19.0.1'})} }
    Assert-Equal (Test-TunLikeAdapterPresent) $true
    Assert-True (!(Test-BenchmarkAddress '198.20.0.1'))
}

Test-Case 'historical XML correlates only near events on matching interfaces, drops stale data and redacts identities' {
    function Read-WlanEvents {
        $records = @(foreach ($sample in @(
            @(12011,315,'a','<Data Name="EapType">25</Data>'),
            @(12012,80,'a','<Data Name="Identity">private-id</Data>'),
            @(8003,65,'b','<Data Name="ReasonCode">0x3800b</Data>'),
            @(12014,60,'a','<Data Name="EapType">26</Data>'),
            @(11006,40,'a','<Data Name="ErrorCode">0x5B4</Data>'),
            @(12013,35,'a','<Data Name="EAPErrorCode">1359</Data>'),
            @(8002,30,'a','<Data Name="RSSI">-83</Data>'),
            @(8001,2000,'a','<Data Name="ProfileName">old</Data>')
        )) {
            [pscustomobject]@{id=$sample[0];time=[datetime]::Now.AddSeconds(-$sample[1])
                xml="<Event><EventData>$($sample[3])<Data Name='DeviceGuid'>$($sample[2])</Data></EventData></Event>"}
        })
        [pscustomobject]@{source='WLAN-AutoConfig';status='Available';records=$records}
        [pscustomobject]@{source='EapMethods-RasTls';status='Available';records=@(
            [pscustomobject]@{id=107;time=[datetime]::Now.AddSeconds(-70);xml='<Event><EventData><Data Name="ServerName">wifi.whut.edu.cn</Data><Data Name="CAThumbprint">private-ca</Data></EventData></Event>'}
            [pscustomobject]@{id=100;time=[datetime]::Now.AddSeconds(-75);xml='<Event><EventData><Data Name="uint1">25</Data></EventData></Event>'}
        )}
        [pscustomobject]@{source='EapHost';status='Unavailable';records=@()}
        [pscustomobject]@{source='EapMethods-RasChap';status='Available';records=@(
            [pscustomobject]@{id=101;time=[datetime]::Now.AddSeconds(-20);xml='<broken'}
        )}
    }
    $history = Get-WlanHistory @{a=7;b=9}
    Assert-Equal $history.status 'Partial'
    Assert-Equal $history.sources[3].status 'Partial'
    $events = $history.events
    Assert-Equal $events.Count 9
    Assert-Equal $events[0].outcome 'WEAK_SIGNAL'
    Assert-Equal $events[0].rssiDbm -83
    Assert-Equal $events[1].outcome 'AUTH_FAILED'
    Assert-Equal $events[1].code '0x54F'
    Assert-Equal $events[2].outcome 'AUTH_TIMEOUT'
    Assert-Equal $events[2].previousOutcome 'AUTH_RESTARTED'
    Assert-Equal $events[3].previousOutcome 'AUTH_SUCCEEDED'
    Assert-Equal $events[3].method 'MSCHAPv2'
    Assert-Equal $events[4].outcome 'DRIVER_DISCONNECTED'
    Assert-Equal $events[5].interfaceIndex $null
    Assert-Equal $events[6].method 'PEAP'
    Assert-Equal $events[7].previousOutcome $null
    Assert-True (($history | ConvertTo-Json -Depth 6) -notmatch 'private-|wifi\.whut|Identity|DeviceGuid|password|RADIUS')
}
Test-Case 'missing logs, time budget and changed event formats degrade independently' {
    function Get-WinEvent { throw 'log missing' }
    $logs = @(Read-WlanEvents ([datetime]::Now.AddMinutes(-30)))
    Assert-Equal $logs.Count 4
    Assert-Equal @($logs | Where-Object status -EQ Unavailable).Count 4
    $record = [pscustomobject]@{id=9999;time=[datetime]::Now;xml='<Event><EventData><Data>unstructured</Data></EventData></Event>'}
    Assert-Equal (ConvertFrom-WlanEvent $record WLAN-AutoConfig @{}).outcome 'UNKNOWN'
    function Read-WlanEvents { Start-Sleep -Seconds 5 }
    Assert-Equal (Get-WlanHistory @{}).status 'Timeout'
}
Test-Case 'inspect CLI returns a single versioned JSON object, never initializes state even on usage error' {
    $savedLocal = $env:LOCALAPPDATA
    $directory = Join-Path ([IO.Path]::GetTempPath()) ('wutnet-inspect-' + [guid]::NewGuid().ToString('N'))
    $writer = [IO.StringWriter]::new()
    $original = [Console]::Out
    try {
        $env:LOCALAPPDATA = $directory
        function Get-NetAdapter { throw 'unavailable' }
        function Get-NetIPAddress { throw 'unavailable' }
        function Get-NetIPInterface { throw 'unavailable' }
        function Get-NetRoute { throw 'unavailable' }
        function Get-NetConnectionProfile { throw 'unavailable' }
        function Get-DnsClientServerAddress { throw 'unavailable' }
        function Get-DnsClientCache { throw 'unavailable' }
        [Console]::SetOut($writer)
        $cli = Join-Path $root 'whut-net.ps1'
        $extra = @(& $cli inspect -Json)
        Assert-Equal $LASTEXITCODE 0
        Assert-Equal $extra.Count 0
        $parsed = $writer.ToString() | ConvertFrom-Json
        Assert-Equal $parsed.schemaVersion 1
        Assert-Equal $parsed.interfaces.Count 0
        Assert-Equal $parsed.unavailable.Count 7
        Assert-Equal $parsed.routes.Count 2
        & $cli inspect -Label invalid
        Assert-Equal $LASTEXITCODE 50
        Assert-True (!(Test-Path -LiteralPath $directory))
    }
    finally {
        [Console]::SetOut($original)
        $writer.Dispose()
        $env:LOCALAPPDATA = $savedLocal
    }
}
Test-Case 'diagnose retains online and portal JSON contracts with one local snapshot and unchanged probe count' {
    $counts = @{snapshots=0;probes=0}
    function Get-LocalInspection { $counts.snapshots++; [pscustomobject]@{schemaVersion=1;tunHint=$true} }
    function Test-Internet { $counts.probes++; return $online }
    function Resolve-PortalSession {
        if ($online) { throw 'unnecessary request' }
        [pscustomobject]@{Portal=$portal;NasId='test';UserIpHint='';Bootstrap=$null;Session=$null;ApiBasePath='/api';CsrfToken='private'}
    }
    function Get-CurrentNetworkFingerprint { New-TestNetwork }
    function Get-WhutAccountStatus { [pscustomobject]@{code=1} }
    function Test-Path { $false }
    function Read-ProtectedPassword { throw 'no credentials' }
    function Write-ResultJson { param($Object) $counts.result = $Object | ConvertTo-Json -Depth 8 | ConvertFrom-Json }
    $saved = $Script:JsonMode
    try {
        $Script:JsonMode = $true
        $online = $true
        Assert-Equal (Invoke-DiagnoseCommand) 0
        Assert-Equal $counts.result.state 'Online'
        Assert-True ($counts.result.internet -and $counts.result.tunDetected -and !$counts.result.accountChecked)
        Assert-Equal $counts.result.inspection.schemaVersion 1
        Assert-True (!$counts.result.configPresent -and !$counts.result.credentialPresent)
        $online = $false
        Assert-Equal (Invoke-DiagnoseCommand) 0
        Assert-Equal $counts.result.state 'WhutPortal'
        Assert-True ($counts.result.portalVerified -and $counts.result.physicalResolved -and !$counts.result.networkTrusted)
        Assert-Equal $counts.result.accountCode 1
        Assert-Equal $counts.result.csrf 'OK'
        Assert-Equal $counts.result.inspection.schemaVersion 1
        Assert-Equal $counts.probes 2
        Assert-Equal $counts.snapshots 2
    }
    finally { $Script:JsonMode = $saved }
}
Test-Case 'run, login and automatic online paths skip all new inspection work' {
    function Get-LocalInspection { throw 'unexpected local inspection' }
    function Get-WlanHistory { throw 'unexpected history' }
    function Test-Internet { $true }
    function Enter-AutoMutex { [Threading.Mutex]::new($true) }
    function Get-AutoCooldownRemaining { 0 }
    function Register-AutoSuccess { return }
    Assert-Equal (Invoke-RunCommand) 0
    Assert-Equal (Invoke-LoginCommand) 0
    Assert-Equal (Invoke-AutoCommand) 0
}
