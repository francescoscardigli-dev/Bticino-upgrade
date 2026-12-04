<#
.SYNOPSIS
    Individua il videocitofono BTicino Classe 100X/300X sulla rete di casa e ne
    elenca le porte TCP aperte, in modo non invasivo e in sola lettura.

.DESCRIPTION
    Versione per Windows (PowerShell 5.1 o successivo): non installa nulla.
    Fa le stesse cose di scan_citofono.py:
      1. mostra IP del PC, subnet e gateway;
      2. legge la tabella ARP e, se il citofono non c'e', invia 1 datagramma UDP
         da 1 byte (porta 9) a ogni indirizzo della subnet, solo per popolarla;
      3. riconosce il citofono dal prefisso MAC (BTicino/Legrand/Netatmo) o dal nome;
      4. SOLO sull'IP confermato: connessioni TCP semplici sulle porte, poi lettura
         passiva del banner, handshake TLS senza credenziali e, per le sole porte
         HTTP/RTSP note, una richiesta HEAD/OPTIONS.
    Nessun login, nessuna password provata, nessun comando OpenWebNet o SIP,
    nessuna modifica al dispositivo.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1 -DiscoverOnly
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1 -Quick
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1 -Target 192.168.1.50
#>
[CmdletBinding()]
param(
    [string]$Target,
    [switch]$DiscoverOnly,
    [switch]$NoSweep,
    [switch]$Quick,
    [string]$Ports = '1-65535',
    [int]$TimeoutMs = 1000,
    [int]$BatchSize = 256,
    [switch]$NoTls,
    [switch]$Yes,
    [string]$OutDir
)

$ErrorActionPreference = 'Continue'
$ScriptVersion = '1.0'

# Prefissi MAC (OUI) dal registro IEEE, come riportato nel database "manuf" di Wireshark.
$OuiPrefixes = [ordered]@{
    '000350'    = 'BTicino S.p.A.'
    '000474'    = 'Legrand'
    '0026EC'    = 'Legrand Home Systems'
    '90028A'    = 'Shenzhen Shidean Legrand Electronic Products'
    'C05F87'    = 'Legrand Intelligent Electrical (Huizhou)'
    '6462666'   = 'Pass & Seymour (Legrand)'
    '70B3D5093' = 'Legrand Electric Ltd'
    '70EE50'    = 'Netatmo'
}
$HostHint = '(bticino|legrand|netatmo|c1x|c3x|c100x|c300x|classe|citofon|intercom)'

$KnownPorts = @{
    21    = "FTP (vsftpd): usato da MyHOME Suite per firmware/configurazione, di norma attivo solo durante un aggiornamento"
    22    = "SSH (dropbear): sul firmware originale di norma non è avviato; presente sui firmware modificati"
    23    = "Telnet"
    53    = "DNS"
    80    = "HTTP"
    443   = "HTTPS"
    554   = "RTSP (video)"
    1883  = "MQTT"
    1984  = "go2rtc (API/WebRTC), tipico dei firmware modificati"
    5060  = "SIP (flexisip)"
    5061  = "SIP su TLS (flexisip): segnalazione delle chiamate audio/video"
    5678  = "servizio interno BTicino ammesso dal firewall (scopo non documentato)"
    6554  = "RTSP di c300x-controller (firmware modificato)"
    8080  = "HTTP alternativo / API di c300x-controller (firmware modificato)"
    8091  = "agente di ha-bticino-c300x (firmware modificato)"
    8443  = "HTTPS alternativo"
    8554  = "RTSP (go2rtc / bridge su firmware modificato)"
    20000 = "OpenWebNet in chiaro (comandi ed eventi del bus SCS)"
    20005 = "XML-OpenWebNet"
    40000 = "OpenWebNet su TLS"
    40005 = "XML-OpenWebNet su TLS"
    50003 = "JSON-RPC su TLS-PSK: messa in servizio locale dall'app"
}
$InternalOnly = @(20001, 30006, 30007, 30013, 31006, 31007, 31013, 60000)
$HttpPorts = @(80, 81, 1984, 5000, 8000, 8008, 8080, 8081, 8088, 8091, 8099, 8123, 8888, 9000, 9090)
$HttpsPorts = @(443, 4443, 8443, 9443)
$RtspPorts = @(554, 5554, 6554, 8554)
$QuickExtra = @(25, 81, 88, 110, 111, 135, 139, 143, 445, 502, 1080, 1194, 1900, 2000, 2323,
    3000, 3306, 3389, 4433, 4443, 5000, 5001, 5353, 5555, 6000, 7000, 7547, 7667,
    8000, 8001, 8008, 8081, 8088, 8099, 8123, 8883, 8888, 9000, 9090, 9100, 9443,
    10000, 49152, 62078)

# ------------------------------------------------------------------ utilità

$Lines = New-Object System.Collections.Generic.List[string]
function Out-Rep([string]$Text = '') { Write-Host $Text; $script:Lines.Add($Text) }
function Out-Title([string]$Text) { Out-Rep ''; Out-Rep ('=' * 78); Out-Rep $Text; Out-Rep ('=' * 78) }

function Format-Printable([string]$Text, [int]$Limit = 220) {
    if (-not $Text) { return '' }
    $t = $Text -replace "`r`n", ' | ' -replace "`n", ' | ' -replace "`r", ' | '
    $t = [regex]::Replace($t, '[^\x20-\x7E]', '.')
    $t = $t.Trim([char[]]@(' ', '|'))
    if ($t.Length -gt $Limit) { $t = $t.Substring(0, $Limit) + '...' }
    return $t
}

function Get-Vendor([string]$Mac) {
    $h = ($Mac -replace '[-:]', '').ToUpper()
    foreach ($k in $OuiPrefixes.Keys) { if ($h.StartsWith($k)) { return $OuiPrefixes[$k] } }
    return ''
}

function ConvertTo-Int64IP([string]$Addr) {
    $p = $Addr.Split('.')
    return ([int64]$p[0] -shl 24) + ([int64]$p[1] -shl 16) + ([int64]$p[2] -shl 8) + [int64]$p[3]
}
function ConvertFrom-Int64IP([int64]$N) {
    return '{0}.{1}.{2}.{3}' -f (($N -shr 24) -band 255), (($N -shr 16) -band 255), (($N -shr 8) -band 255), ($N -band 255)
}
function Get-SubnetInfo([string]$Addr, [int]$Prefix) {
    $size = [int64][math]::Pow(2, 32 - $Prefix)
    $n = ConvertTo-Int64IP $Addr
    $net = $n - ($n % $size)
    return [pscustomobject]@{ Network = $net; Size = $size; Cidr = ('{0}/{1}' -f (ConvertFrom-Int64IP $net), $Prefix) }
}
function Test-PrivateIPv4([string]$Addr) {
    if ($Addr -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    $b = $Addr.Split('.') | ForEach-Object { [int]$_ }
    if (@($b | Where-Object { $_ -gt 255 }).Count -gt 0) { return $false }
    return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)
}

# ------------------------------------------------------------ 1. rete del PC

function Get-PrimaryIP {
    try {
        $u = New-Object System.Net.Sockets.UdpClient
        $u.Connect('8.8.8.8', 53)   # nessun pacchetto inviato: serve solo a scegliere l'interfaccia
        $a = $u.Client.LocalEndPoint.Address.ToString()
        $u.Close()
        return $a
    } catch { return $null }
}

function Get-PcNetwork {
    $res = @()
    try {
        $cfgs = Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4Address }
        foreach ($c in $cfgs) {
            $gw = ''
            if ($c.IPv4DefaultGateway) { $gw = [string](@($c.IPv4DefaultGateway)[0].NextHop) }
            foreach ($a in @($c.IPv4Address)) {
                if ($a.IPAddress -like '127.*') { continue }
                $res += [pscustomobject]@{ Iface = [string]$c.InterfaceAlias; IP = [string]$a.IPAddress; Prefix = [int]$a.PrefixLength; Gateway = $gw }
            }
        }
    } catch { }
    return $res
}

# --------------------------------------------------------- 2. individuazione

function Get-Neighbors {
    $map = @{}
    $ok = $false
    try {
        foreach ($n in (Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
            if ($n.State -eq 'Unreachable' -or $n.State -eq 'Incomplete') { continue }
            if ($n.LinkLayerAddress) { $map[[string]$n.IPAddress] = [string]$n.LinkLayerAddress }
        }
        $ok = $true
    } catch { }
    if (-not $ok) {
        $out = (arp -a) | Out-String
        foreach ($m in [regex]::Matches($out, '(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})')) {
            $map[$m.Groups[1].Value] = $m.Groups[2].Value
        }
    }
    $res = @{}
    foreach ($k in $map.Keys) {
        $mac = ($map[$k] -replace '-', ':').ToLower()
        if ($mac.Length -ne 17) { continue }
        $first = [Convert]::ToInt32($mac.Substring(0, 2), 16)
        if ($mac -eq '00:00:00:00:00:00' -or ($first -band 1)) { continue }   # vuota, multicast, broadcast
        $res[$k] = $mac
    }
    return $res
}

function Send-ArpNudge($Subnet, [string]$OwnIp) {
    # 1 datagramma UDP da 1 byte verso la porta 9 ("discard") di ogni host: fa partire
    # solo le richieste ARP che popolano la tabella. Non è una scansione di porte.
    $u = New-Object System.Net.Sockets.UdpClient
    $payload = [byte[]](0)
    $sent = 0
    for ($i = 1; $i -lt $Subnet.Size - 1; $i++) {
        $dest = ConvertFrom-Int64IP ($Subnet.Network + $i)
        if ($dest -eq $OwnIp) { continue }
        try { [void]$u.Send($payload, 1, $dest, 9); $sent++ } catch { }
        if ($i % 16 -eq 0) { Start-Sleep -Milliseconds 20 }
    }
    $u.Close()
    return $sent
}

function Resolve-Names([string[]]$Addrs) {
    $tasks = @{}
    foreach ($a in $Addrs) { try { $tasks[$a] = [System.Net.Dns]::GetHostEntryAsync($a) } catch { } }
    if ($tasks.Count -gt 0) {
        try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($tasks.Values), 4000) } catch { }
    }
    $names = @{}
    foreach ($a in $Addrs) {
        $name = ''
        $t = $tasks[$a]
        if ($t -and $t.Status -eq 'RanToCompletion') { $name = [string]$t.Result.HostName; if ($name -eq $a) { $name = '' } }
        $names[$a] = $name
    }
    return $names
}

function Show-Neighbors($Neighbors, $Names) {
    Out-Rep ''
    Out-Rep 'Nessun dispositivo con MAC o nome riconducibili a BTicino/Legrand/Netatmo.'
    Out-Rep "Dispositivi visti nella tabella ARP (controlla anche l'elenco DHCP del router,"
    Out-Rep "o il menu Impostazioni > Wi-Fi del citofono, che mostra l'indirizzo IP):"
    foreach ($k in ($Neighbors.Keys | Sort-Object { ConvertTo-Int64IP $_ })) {
        Write-Host ('   {0,-15}  {1}  {2}' -f $k, $Neighbors[$k], $Names[$k])   # solo a video
    }
}

# ------------------------------------------------------------- 3. scansione

function ConvertTo-PortList([string]$Spec) {
    $set = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($part in $Spec.Split(',')) {
        $part = $part.Trim()
        if (-not $part) { continue }
        if ($part -match '^(\d+)-(\d+)$') {
            $a = [int]$Matches[1]; $b = [int]$Matches[2]
            for ($p = $a; $p -le $b; $p++) { [void]$set.Add($p) }
        } elseif ($part -match '^\d+$') { [void]$set.Add([int]$part) }
        else { throw "Porta non valida: $part" }
    }
    foreach ($p in $set) { if ($p -lt 1 -or $p -gt 65535) { throw "Porta fuori intervallo: $p" } }
    return [int[]]@($set)
}

function Invoke-ConnectScan([string]$Addr, [int[]]$PortList, [int]$Timeout, [int]$Batch, [string]$Activity) {
    $status = @{}
    $ipObj = [System.Net.IPAddress]::Parse($Addr)
    $total = $PortList.Count
    for ($i = 0; $i -lt $total; $i += $Batch) {
        $end = [math]::Min($i + $Batch, $total) - 1
        $chunk = @($PortList[$i..$end])
        $clients = New-Object 'System.Collections.Generic.List[System.Net.Sockets.TcpClient]'
        $tasks = New-Object 'System.Collections.Generic.List[System.Threading.Tasks.Task]'
        foreach ($p in $chunk) {
            $c = New-Object System.Net.Sockets.TcpClient
            $clients.Add($c)
            $tasks.Add($c.ConnectAsync($ipObj, [int]$p))
        }
        try { [void][System.Threading.Tasks.Task]::WaitAll($tasks.ToArray(), $Timeout) } catch { }
        for ($k = 0; $k -lt $chunk.Count; $k++) {
            $t = $tasks[$k]
            $port = [int]$chunk[$k]
            if ($t.Status -eq 'RanToCompletion') { $status[$port] = 'aperta' }
            elseif ($t.IsFaulted) {
                $se = $t.Exception.InnerException
                if ($se -is [System.Net.Sockets.SocketException] -and [string]$se.SocketErrorCode -eq 'ConnectionRefused') { $status[$port] = 'chiusa' }
                else { $status[$port] = 'errore' }
            } else { $status[$port] = 'silenziosa' }
            try { $clients[$k].Close() } catch { }
        }
        $done = $end + 1
        $open = @($status.Values | Where-Object { $_ -eq 'aperta' }).Count
        Write-Progress -Activity $Activity -Status ('{0}/{1} porte, aperte finora: {2}' -f $done, $total, $open) -PercentComplete ([int](100 * $done / $total))
    }
    Write-Progress -Activity $Activity -Completed
    return $status
}

# ------------------------------------------------- 4. riconoscimento servizi

function Get-TcpText([string]$Addr, [int]$Port, [string]$Send = '', [int]$WaitMs = 2500) {
    # Senza $Send si limita ad ascoltare (banner passivo).
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync([System.Net.IPAddress]::Parse($Addr), $Port)
        if (-not $t.Wait(3000)) { return '' }
        $s = $c.GetStream()
        if ($Send) { $b = [System.Text.Encoding]::ASCII.GetBytes($Send); $s.Write($b, 0, $b.Length) }
        $buf = New-Object byte[] 1024
        $r = $s.ReadAsync($buf, 0, $buf.Length)
        if ($r.Wait($WaitMs) -and $r.Result -gt 0) { return (Format-Printable ([System.Text.Encoding]::ASCII.GetString($buf, 0, $r.Result))) }
        return ''
    } catch { return '' } finally { $c.Close() }
}

function Get-TlsInfo([string]$Addr, [int]$Port, [bool]$HttpHead) {
    # Handshake TLS senza credenziali, solo per leggere versione e certificato.
    $info = [ordered]@{}
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync([System.Net.IPAddress]::Parse($Addr), $Port)
        if (-not $t.Wait(4000)) { $info.errore = 'nessuna risposta TLS'; return $info }
        $c.ReceiveTimeout = 6000
        $c.SendTimeout = 6000
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($snd, $cert, $chain, $errs) return $true }
        $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, $cb)
        $protos = [System.Security.Authentication.SslProtocols]'Tls, Tls11, Tls12'
        $ssl.AuthenticateAsClient($Addr, $null, $protos, $false)
        $info.versione = [string]$ssl.SslProtocol
        $info.cifrario = '{0} {1} bit' -f $ssl.CipherAlgorithm, $ssl.CipherStrength
        if ($ssl.RemoteCertificate) {
            $c2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
            $info.soggetto = $c2.Subject
            $info.emittente = $c2.Issuer
            $info.valido_fino = $c2.NotAfter.ToString('yyyy-MM-dd')
            $info.pem = "-----BEGIN CERTIFICATE-----`r`n" + [Convert]::ToBase64String($c2.RawData, 'InsertLineBreaks') + "`r`n-----END CERTIFICATE-----`r`n"
        }
        if ($HttpHead) {
            $b = [System.Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.0`r`nHost: $Addr`r`nUser-Agent: scan-citofono`r`n`r`n")
            $ssl.Write($b, 0, $b.Length)
            $buf = New-Object byte[] 1024
            $n = $ssl.Read($buf, 0, $buf.Length)
            if ($n -gt 0) { $info.http = Format-Printable ([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)) }
        }
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        $info.errore = 'handshake TLS non riuscito: ' + $e.Message
    } finally { $c.Close() }
    return $info
}

function Get-ServiceInfo([string]$Addr, [int]$Port) {
    $info = [ordered]@{ porta = $Port; servizio_noto = ''; banner = '' }
    if ($KnownPorts.ContainsKey($Port)) { $info.servizio_noto = $KnownPorts[$Port] }
    $info.banner = Get-TcpText $Addr $Port
    if ($info.banner) { return $info }
    if ($RtspPorts -contains $Port) {
        $info.rtsp = Get-TcpText $Addr $Port ("OPTIONS rtsp://{0}:{1}/ RTSP/1.0`r`nCSeq: 1`r`nUser-Agent: scan-citofono`r`n`r`n" -f $Addr, $Port)
    } elseif ($HttpPorts -contains $Port) {
        $info.http = Get-TcpText $Addr $Port ("HEAD / HTTP/1.0`r`nHost: {0}`r`nUser-Agent: scan-citofono`r`n`r`n" -f $Addr)
    } elseif (-not $NoTls) {
        $info.tls = Get-TlsInfo $Addr $Port ($HttpsPorts -contains $Port)
    }
    return $info
}

function Get-Notes($Services, [int]$ErrCount, [int]$Total) {
    $notes = @()
    $open = @($Services | ForEach-Object { $_.porta })
    $certText = (@($Services | ForEach-Object { if ($_.tls) { '{0} {1}' -f $_.tls.soggetto, $_.tls.emittente } }) -join ' ').ToLower()
    if ($open.Count -eq 0) {
        $notes += "Nessuna porta TCP aperta verso la LAN: il citofono parla solo con il cloud (tipico con il firewall di serie attivo). Dalla rete locale non c'è nulla da sfruttare."
    }
    if ($open -contains 22) {
        $notes += "SSH (22) raggiungibile. Sul firmware originale del 100X di norma non è avviato: se il firmware non è mai stato modificato, va capito perché è attivo. NON tentare accessi."
    }
    if ($open -contains 20000) {
        $notes += "OpenWebNet (20000) raggiungibile dalla LAN. Sul 100X di serie, secondo i progetti community, è ammesso solo via USB. Il protocollo usa una password numerica, che dopo un reset torna quella di fabbrica (pubblica): tieni il citofono in una rete separata e fidata."
    }
    if ($open -contains 21) {
        $notes += "FTP (21) aperto: di norma si apre solo durante aggiornamenti con MyHOME Suite. Da riverificare più tardi: se resta aperto è da approfondire."
    }
    if (@($open | Where-Object { @(6554, 8080, 8091, 1984, 8554) -contains $_ }).Count -gt 0) {
        $notes += "Porte tipiche di firmware modificati (c300x-controller, go2rtc, agenti per Home Assistant)."
    }
    $internal = @($open | Where-Object { $InternalOnly -contains $_ })
    if ($internal.Count -gt 0) {
        $notes += ("Porte che dovrebbero essere solo interne risultano raggiungibili: {0}. Anomalia da segnalare." -f ($internal -join ', '))
    }
    if ($open -contains 5061) { $notes += "SIP su TLS (5061): è il canale delle chiamate verso app e cloud, normale sul firmware di serie." }
    if ($open -contains 50003) { $notes += "50003: protocollo locale di messa in servizio usato dall'app (TLS con chiave condivisa), normale." }
    if ($certText -match 'iotleg|bticino|legrand') {
        $notes += "I certificati citano domini Legrand/BTicino (es. *.bs.iotleg.com): indizio della piattaforma Door Entry (firmware 1.x). Da confermare con la versione firmware nel menu del citofono."
    }
    if ($certText -match 'netatmo') { $notes += "I certificati citano Netatmo: indizio della piattaforma Home + Security (firmware 2.x)." }
    if ($Total -gt 0 -and $ErrCount -gt ($Total / 2)) {
        $notes += "Molte connessioni in errore: il dispositivo potrebbe essere spento, in standby Wi-Fi o non raggiungibile. Riprova con -TimeoutMs 2000."
    }
    return $notes
}

function Save-Results($Result) {
    $Lines | Out-File -FilePath (Join-Path $OutDir 'report.txt') -Encoding UTF8
    $Result | ConvertTo-Json -Depth 6 | Out-File -FilePath (Join-Path $OutDir 'report.json') -Encoding UTF8
    Write-Host ''
    Write-Host ('Risultati salvati in: {0}' -f $OutDir)
}

function Confirm-Yes([string]$Prompt) {
    $ans = Read-Host $Prompt
    return @('s', 'si', 'sì', 'y', 'yes') -contains $ans.Trim()
}

# ---------------------------------------------------------------------- main

$started = Get-Date
if (-not $OutDir) { $OutDir = Join-Path (Get-Location) ('risultati_scan_' + $started.ToString('yyyyMMdd-HHmmss')) }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$result = [ordered]@{ versione_script = $ScriptVersion; data = $started.ToString('s'); sistema = [string][Environment]::OSVersion.VersionString }

# 1. rete
Out-Title '1. RETE DEL PC'
$ownIp = Get-PrimaryIP
$nets = @(Get-PcNetwork)
$chosen = $null
foreach ($n in $nets) { if ($n.IP -eq $ownIp) { $chosen = $n } }
if (-not $chosen -and $nets.Count -gt 0) { $chosen = $nets[0] }
foreach ($n in $nets) {
    $alias = $n.Iface.Substring(0, [math]::Min(22, $n.Iface.Length))
    $mark = ''
    if ($n -eq $chosen) { $mark = '   <- principale' }
    $gwText = '-'
    if ($n.Gateway) { $gwText = $n.Gateway }
    Out-Rep ('  interfaccia {0,-22} IP {1,-15} /{2,-2}  gateway {3}{4}' -f $alias, $n.IP, $n.Prefix, $gwText, $mark)
}
$subnet = $null
if ($chosen) {
    $subnet = Get-SubnetInfo $chosen.IP $chosen.Prefix
    $gwText = '-'
    if ($chosen.Gateway) { $gwText = $chosen.Gateway }
    Out-Rep ''
    Out-Rep ('  IP del PC: {0}   subnet: {1}   gateway: {2}' -f $chosen.IP, $subnet.Cidr, $gwText)
    $result.pc = [ordered]@{ ip = $chosen.IP; subnet = $subnet.Cidr; gateway = $chosen.Gateway }
} else {
    Out-Rep ('  Configurazione non letta automaticamente (IP principale: {0}).' -f $ownIp)
    $result.pc = [ordered]@{ ip = $ownIp; subnet = ''; gateway = '' }
}
$sweep = $null
if ($chosen -and (Test-PrivateIPv4 $chosen.IP)) {
    if ($chosen.Prefix -ge 22) { $sweep = $subnet } else { $sweep = Get-SubnetInfo $chosen.IP 24 }
}

# 2. individuazione
$neighbors = @{}
if (-not $Target -or $DiscoverOnly) {
    Out-Title '2. INDIVIDUAZIONE DEL CITOFONO'
    $neighbors = Get-Neighbors
    $found = @($neighbors.Keys | Where-Object { Get-Vendor $neighbors[$_] })
    if ($found.Count -eq 0 -and -not $NoSweep -and $sweep) {
        Out-Rep ('  Tabella ARP letta ({0} voci), nessun prefisso noto. Invio 1 pacchetto UDP' -f $neighbors.Count)
        Out-Rep ('  a ciascun indirizzo di {0} per popolarla (nessuna porta viene scansionata)...' -f $sweep.Cidr)
        $sent = Send-ArpNudge $sweep $chosen.IP
        Start-Sleep -Seconds 3
        $neighbors = Get-Neighbors
        Out-Rep ('  Pacchetti inviati: {0}. Voci nella tabella ARP ora: {1}.' -f $sent, $neighbors.Count)
    }
    $names = Resolve-Names ([string[]]@($neighbors.Keys))
    $candidates = @()
    foreach ($k in $neighbors.Keys) {
        $vend = Get-Vendor $neighbors[$k]
        $hn = $names[$k]
        if ($vend -or ($hn -match $HostHint)) {
            if (-not $vend) { $vend = '?' }
            $candidates += [pscustomobject]@{ ip = $k; mac = $neighbors[$k]; produttore = $vend; nome_host = $hn }
        }
    }
    $candidates = @($candidates | Sort-Object @{ Expression = { $_.produttore -eq '?' } }, @{ Expression = { ConvertTo-Int64IP $_.ip } })
    $result.candidati = $candidates
    $result.dispositivi_visti = $neighbors.Count
    if ($candidates.Count -gt 0) {
        Out-Rep ''
        Out-Rep ('  Candidati trovati (su {0} dispositivi nella tabella ARP):' -f $neighbors.Count)
        for ($i = 0; $i -lt $candidates.Count; $i++) {
            $c = $candidates[$i]
            Out-Rep ('   [{0}] {1,-15}  {2}  {3,-32} {4}' -f ($i + 1), $c.ip, $c.mac, $c.produttore, $c.nome_host)
        }
    }
    if ($DiscoverOnly) {
        if ($candidates.Count -eq 0) { Show-Neighbors $neighbors $names }
        Save-Results $result
        return
    }
    if ($candidates.Count -eq 1) {
        if (Confirm-Yes ('Scansiono le porte TCP di {0} ({1})? [s/N]' -f $candidates[0].ip, $candidates[0].mac)) { $Target = $candidates[0].ip }
    } elseif ($candidates.Count -gt 1) {
        $ans = Read-Host 'Numero del dispositivo da scansionare (Invio per uscire)'
        if ($ans -match '^\d+$' -and [int]$ans -ge 1 -and [int]$ans -le $candidates.Count) { $Target = $candidates[[int]$ans - 1].ip }
    } else {
        Show-Neighbors $neighbors $names
        $Target = (Read-Host 'IP del citofono da scansionare (Invio per uscire)').Trim()
    }
    if (-not $Target) {
        Out-Rep ''
        Out-Rep 'Nessuna scansione eseguita.'
        Save-Results $result
        return
    }
} else {
    $neighbors = Get-Neighbors
    if (-not $Yes) {
        if (-not (Confirm-Yes ('Scansiono SOLO {0}? [s/N]' -f $Target))) { Out-Rep 'Nessuna scansione eseguita.'; return }
    }
}

if (-not (Test-PrivateIPv4 $Target)) {
    Out-Rep ("Per prudenza lo script scansiona solo indirizzi IPv4 privati della rete di casa: {0} non lo è." -f $Target)
    return
}
if ($subnet) {
    $tn = ConvertTo-Int64IP $Target
    if ($tn -lt $subnet.Network -or $tn -ge ($subnet.Network + $subnet.Size)) {
        Out-Rep ('Attenzione: {0} non appartiene alla subnet del PC ({1}).' -f $Target, $subnet.Cidr)
    }
}
$targetMac = ''
if ($neighbors.ContainsKey($Target)) { $targetMac = $neighbors[$Target] }
$result.obiettivo = [ordered]@{ ip = $Target; mac = $targetMac; produttore = (Get-Vendor $targetMac) }

# 3. scansione porte
$priority = @($KnownPorts.Keys) + $InternalOnly
if ($Quick) { $portList = [int[]]@(($priority + $QuickExtra) | Sort-Object -Unique) }
else { $portList = ConvertTo-PortList $Ports }
$prioSet = New-Object 'System.Collections.Generic.HashSet[int]'
foreach ($p in $priority) { [void]$prioSet.Add([int]$p) }
$ordered = New-Object 'System.Collections.Generic.List[int]'
foreach ($p in $portList) { if ($prioSet.Contains($p)) { $ordered.Add($p) } }
foreach ($p in $portList) { if (-not $prioSet.Contains($p)) { $ordered.Add($p) } }
$portList = $ordered.ToArray()

Out-Title ('3. SCANSIONE TCP DI {0}' -f $Target)
Out-Rep ('  {0} porte, connessioni TCP semplici (nessun login), timeout {1} ms, gruppi da {2}.' -f $portList.Count, $TimeoutMs, $BatchSize)
if ($portList.Count -gt 5000) {
    $mins = [math]::Ceiling(($portList.Count / $BatchSize) * ($TimeoutMs / 1000.0) / 60)
    Out-Rep ('  Durata indicativa: fino a {0} minuti.' -f $mins)
}
$t0 = Get-Date
$status = Invoke-ConnectScan $Target $portList $TimeoutMs $BatchSize 'Scansione TCP del citofono'
$retry = @($priority | Where-Object { $status.ContainsKey([int]$_) -and ($status[[int]$_] -eq 'silenziosa' -or $status[[int]$_] -eq 'errore') })
if ($retry.Count -gt 0) {
    $again = Invoke-ConnectScan $Target ([int[]]$retry) ([math]::Max(3000, $TimeoutMs * 3)) 16 'Seconda verifica porte note'
    foreach ($k in $again.Keys) { if ($again[$k] -eq 'aperta' -or $status[$k] -eq 'errore') { $status[$k] = $again[$k] } }
}
$elapsed = [int]((Get-Date) - $t0).TotalSeconds
$openPorts = @($status.Keys | Where-Object { $status[$_] -eq 'aperta' } | Sort-Object)
$counts = [ordered]@{}
foreach ($s in @('aperta', 'chiusa', 'silenziosa', 'errore')) { $counts[$s] = @($status.Values | Where-Object { $_ -eq $s }).Count }
Out-Rep ('  Completata in {0} s: aperte {1}, chiuse {2}, senza risposta (filtrate) {3}, errori {4}.' -f $elapsed, $counts.aperta, $counts.chiusa, $counts.silenziosa, $counts.errore)
Out-Rep "  (Su Windows una porta chiusa può apparire 'senza risposta': conta solo l'elenco delle aperte.)"

# 4. servizi
Out-Title '4. SERVIZI SULLE PORTE APERTE'
$services = @()
foreach ($p in $openPorts) {
    $info = Get-ServiceInfo $Target ([int]$p)
    $services += $info
    $label = ''
    if ($info.servizio_noto) { $label = '  - ' + $info.servizio_noto }
    Out-Rep ''
    Out-Rep ('  Porta {0}/tcp APERTA{1}' -f $p, $label)
    if ($InternalOnly -contains [int]$p) { Out-Rep "    ATTENZIONE: questa porta dovrebbe essere raggiungibile solo dall'interno del dispositivo." }
    if ($info.banner) { Out-Rep ('    banner: {0}' -f $info.banner) }
    if ($info.Contains('http') -and $info.http) { Out-Rep ('    risposta HTTP: {0}' -f $info.http) }
    if ($info.Contains('rtsp') -and $info.rtsp) { Out-Rep ('    risposta RTSP: {0}' -f $info.rtsp) }
    $tlsOk = $false
    if ($info.Contains('tls') -and $info.tls) {
        $tls = $info.tls
        if ($tls.Contains('errore')) { Out-Rep ('    TLS: {0}' -f $tls.errore) }
        else {
            $tlsOk = $true
            Out-Rep ('    TLS: {0}, {1}' -f $tls.versione, $tls.cifrario)
            foreach ($key in @('soggetto', 'emittente', 'valido_fino')) {
                if ($tls.Contains($key) -and $tls[$key]) { Out-Rep ('      {0,-17} {1}' -f (($key -replace '_', ' ') + ':'), $tls[$key]) }
            }
            if ($tls.Contains('http') -and $tls.http) { Out-Rep ('      risposta HTTPS: {0}' -f $tls.http) }
            if ($tls.Contains('pem')) {
                $tls.pem | Out-File -FilePath (Join-Path $OutDir ('certificato_porta_{0}.pem' -f $p)) -Encoding ascii
                $tls.Remove('pem')
            }
        }
    }
    $hasText = $info.banner -or ($info.Contains('http') -and $info.http) -or ($info.Contains('rtsp') -and $info.rtsp)
    if (-not $hasText -and -not $tlsOk) { Out-Rep '    nessun banner (il servizio attende che sia il client a parlare)' }
}
if ($openPorts.Count -eq 0) { Out-Rep '  Nessuna porta TCP aperta.' }

Out-Title '5. NOTE DI LETTURA'
$notes = @(Get-Notes $services $counts.errore $status.Count)
foreach ($note in $notes) { Out-Rep ('  - ' + $note) }
Out-Rep ''
Out-Rep '  Incolla questo riepilogo (o il file report.txt) nella conversazione per l''analisi.'
$result.scansione = [ordered]@{ porte_provate = $portList.Count; durata_s = $elapsed; conteggi = $counts; aperte = [int[]]$openPorts; timeout_ms = $TimeoutMs }
$result.servizi = $services
$result.note = $notes
Save-Results $result
