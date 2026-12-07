using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

const int DefaultTimeoutMs = 500;
const int DefaultConcurrency = 128;

if (args.Any(a => a is "-h" or "--help"))
{
    Console.WriteLine("""
    NetScanner - Escáner de red local directo desde el router (C# / .NET 11)

    Uso:
      dotnet run -- [opciones]

    Opciones:
      -t, --target <objetivo>   IP, rango (192.168.1.1-192.168.1.50) o CIDR (192.168.1.0/24).
                                Si se omite, detecta la red física conectada al router.
      -p, --ports <puertos>     Puertos o rangos (ej. 22,80,443,8000-8100).
      -T, --timeout <ms>        Timeout por sonda en ms (por defecto: 500).
      -c, --concurrency <n>     Sondas simultáneas (por defecto: 128).
          --all-hosts           Escanea puertos en todas las IPs aunque no estén en ARP ni ping.
          --json                Muestra el resultado en formato JSON.
      -h, --help                Muestra esta ayuda.
    """);
    return 0;
}

try
{
    var options = ParseCliOptions(args, DefaultTimeoutMs, DefaultConcurrency);

    using var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cts.Cancel();
    };

    if (!options.OutputJson)
    {
        var routerText = options.GatewayIp is not null ? $" | Router: {options.GatewayIp}" : string.Empty;
        Console.WriteLine($"Red: {options.TargetLabel}{routerText}");
        Console.WriteLine($"Escaneando {options.Targets.Count} IP(s) y {options.Ports.Count} puerto(s)...");
    }

    var summary = await RunScanAsync(options, cts.Token);

    if (options.OutputJson)
    {
        Console.WriteLine(JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true }));
    }
    else
    {
        PrintTable(summary);
    }

    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Escaneo cancelado por el usuario.");
    return 130;
}
catch (Exception ex) when (ex is ArgumentException or ArgumentOutOfRangeException)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    return 1;
}

static async Task<ScanSummary> RunScanAsync(ScanOptions options, CancellationToken ct)
{
    var startedAt = DateTimeOffset.UtcNow;
    using var semaphore = new SemaphoreSlim(options.MaxConcurrency);

    // 1. Barrido ICMP paralelo para despertar dispositivos y poblar la caché ARP
    var pingTasks = options.Targets.Select(async ip =>
    {
        if (options.LocalHost is not null && ip.Equals(options.LocalHost.Ip))
            return (Address: ip, IsPingAlive: true, Rtt: 0L);

        await semaphore.WaitAsync(ct);
        try
        {
            var (isAlive, rtt) = await PingAsync(ip, options.TimeoutMs, ct);
            return (Address: ip, IsPingAlive: isAlive, Rtt: rtt);
        }
        finally
        {
            semaphore.Release();
        }
    });

    var pingResults = await Task.WhenAll(pingTasks);

    // 2. Leer tabla ARP (nativa en Linux / arp -a en Windows y macOS) + inyectar host local
    var arpTable = await ReadArpTableAsync(ct);
    if (options.LocalHost is not null)
    {
        arpTable[options.LocalHost.Ip.ToString()] = options.LocalHost.Mac;
    }

    var candidates = pingResults
        .Where(h => options.ScanUnresponsiveHosts || h.IsPingAlive || arpTable.ContainsKey(h.Address.ToString()))
        .ToList();

    var reportsBag = new ConcurrentBag<HostReport>();

    // 3. Escanear puertos y resolver nombres/fabricantes de TODOS los hosts en paralelo
    var hostTasks = candidates.Select(async host =>
    {
        var ipText = host.Address.ToString();
        var isLocal = options.LocalHost is not null && host.Address.Equals(options.LocalHost.Ip);
        var isGateway = options.GatewayIp is not null && ipText == options.GatewayIp;

        arpTable.TryGetValue(ipText, out var mac);

        var portTasks = options.Ports.Select(async port =>
        {
            await semaphore.WaitAsync(ct);
            try
            {
                var open = await IsPortOpenAsync(host.Address, port, options.TimeoutMs, ct);
                return open ? new OpenPortInfo(port, IdentifyService(port)) : null;
            }
            finally
            {
                semaphore.Release();
            }
        });

        var hostNameTask = DeviceIdentifier.ResolveHostNameAsync(host.Address, isLocal, ct);
        var openPortsArray = await Task.WhenAll(portTasks);
        var hostName = await hostNameTask;

        var openPorts = openPortsArray
            .Where(p => p is not null)
            .Select(p => p!)
            .OrderBy(p => p.Port)
            .ToList();

        var isDetected = host.IsPingAlive || mac is not null || openPorts.Count > 0;
        if (!isDetected) return;

        var state = isLocal
            ? "Este equipo"
            : isGateway
                ? "Router"
                : host.IsPingAlive
                    ? "Ping + ARP"
                    : mac is not null ? "ARP (sin ping)" : "Puerto TCP";

        var deviceType = DeviceIdentifier.IdentifyDeviceLabel(mac, hostName, openPorts, isGateway, isLocal);

        reportsBag.Add(new HostReport(
            ipText,
            mac ?? "-",
            state,
            host.Rtt,
            hostName,
            deviceType,
            openPorts));
    });

    await Task.WhenAll(hostTasks);

    var orderedReports = reportsBag
        .OrderBy(r => NetworkParser.ToUInt32(IPAddress.Parse(r.Address)))
        .ToList();

    return new ScanSummary(
        startedAt,
        DateTimeOffset.UtcNow,
        options.GatewayIp,
        pingResults.Length,
        orderedReports.Count,
        orderedReports.Sum(r => r.OpenPorts.Count),
        orderedReports);
}

static async Task<Dictionary<string, string>> ReadArpTableAsync(CancellationToken ct)
{
    var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    // En Linux leemos directamente la tabla del kernel (no requiere net-tools)
    if (OperatingSystem.IsLinux() && File.Exists("/proc/net/arp"))
    {
        try
        {
            var lines = await File.ReadAllLinesAsync("/proc/net/arp", ct);
            foreach (var line in lines.Skip(1))
            {
                var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 4) continue;

                var ipStr = cols[0];
                var flags = cols[2];
                var macStr = cols[3].ToUpperInvariant();

                if (flags == "0x0" || macStr is "00:00:00:00:00:00" or "FF:FF:FF:FF:FF:FF") continue;
                if (IPAddress.TryParse(ipStr, out var ip) && ip.GetAddressBytes()[0] < 224)
                {
                    map.TryAdd(ipStr, macStr);
                }
            }
            return map;
        }
        catch
        {
            // Fallback a arp -a si /proc/net/arp está restringido
        }
    }

    try
    {
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = "arp",
            Arguments = "-a",
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        });

        if (process is null) return map;

        var output = await process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);

        var regex = new Regex(@"(?<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})");
        foreach (Match match in regex.Matches(output))
        {
            var ipStr = match.Groups["ip"].Value;
            var macStr = match.Groups["mac"].Value.Replace('-', ':').ToUpperInvariant();

            if (macStr is "00:00:00:00:00:00" or "FF:FF:FF:FF:FF:FF" || !IPAddress.TryParse(ipStr, out var ip)) continue;
            if (ip.GetAddressBytes()[0] >= 224) continue;

            map.TryAdd(ipStr, macStr);
        }
    }
    catch
    {
        // Si arp no está disponible, continuamos solo con ping/TCP
    }

    return map;
}

static async Task<(bool IsAlive, long RttMs)> PingAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
{
    try
    {
        using var ping = new Ping();
        var reply = await ping.SendPingAsync(ip, TimeSpan.FromMilliseconds(timeoutMs), cancellationToken: ct);
        return reply.Status == IPStatus.Success ? (true, reply.RoundtripTime) : (false, -1);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
    catch (Exception ex) when (ex is PingException or SocketException or OperationCanceledException)
    {
        return (false, -1);
    }
}

static async Task<bool> IsPortOpenAsync(IPAddress ip, int port, int timeoutMs, CancellationToken ct)
{
    using var client = new TcpClient(AddressFamily.InterNetwork);
    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
    timeoutCts.CancelAfter(timeoutMs);

    try
    {
        await client.ConnectAsync(ip, port, timeoutCts.Token);
        return client.Connected;
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
    catch (Exception ex) when (ex is SocketException or OperationCanceledException)
    {
        return false;
    }
}

static string IdentifyService(int port) => port switch
{
    21 => "FTP",
    22 => "SSH",
    23 => "Telnet",
    25 => "SMTP",
    53 => "DNS",
    80 => "HTTP",
    110 => "POP3",
    135 => "RPC",
    139 => "NetBIOS",
    143 => "IMAP",
    443 => "HTTPS",
    445 => "SMB",
    548 => "AFP",
    587 => "SMTP-Sub",
    631 => "IPP-Print",
    993 => "IMAPS",
    995 => "POP3S",
    1433 => "MSSQL",
    3306 => "MySQL",
    3389 => "RDP",
    5000 => "UPnP/Synology",
    5432 => "PostgreSQL",
    5900 => "VNC",
    6379 => "Redis",
    8008 => "Chromecast",
    8009 => "Cast",
    8080 => "HTTP-Alt",
    8443 => "HTTPS-Alt",
    9100 => "Printer-RAW",
    27017 => "MongoDB",
    62078 => "iPhone-Sync",
    _ => "Unknown"
};

static ScanOptions ParseCliOptions(string[] args, int defaultTimeout, int defaultConcurrency)
{
    string? targetArg = null;
    string? portsArg = null;
    var timeoutMs = defaultTimeout;
    var concurrency = defaultConcurrency;
    var scanAll = false;
    var json = false;

    for (var i = 0; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "-t":
            case "--target":
                targetArg = i + 1 < args.Length ? args[++i] : throw new ArgumentException("Falta valor para --target.");
                break;
            case "-p":
            case "--ports":
                portsArg = i + 1 < args.Length ? args[++i] : throw new ArgumentException("Falta valor para --ports.");
                break;
            case "-T":
            case "--timeout":
                if (i + 1 >= args.Length || !int.TryParse(args[++i], out timeoutMs) || timeoutMs <= 0)
                    throw new ArgumentException("Timeout inválido.");
                break;
            case "-c":
            case "--concurrency":
                if (i + 1 >= args.Length || !int.TryParse(args[++i], out concurrency) || concurrency <= 0)
                    throw new ArgumentException("Concurrencia inválida.");
                break;
            case "--all-hosts":
                scanAll = true;
                break;
            case "--json":
                json = true;
                break;
            default:
                throw new ArgumentException($"Opción desconocida: {args[i]}");
        }
    }

    string? gatewayIp = null;
    LocalHostInfo? localHost = null;

    var detected = NetworkParser.DetectRouterNetwork();
    if (detected is not null)
    {
        localHost = detected.Value.LocalHost;
        if (string.IsNullOrWhiteSpace(targetArg))
        {
            targetArg = detected.Value.Cidr;
            gatewayIp = detected.Value.Gateway;
        }
    }
    else if (string.IsNullOrWhiteSpace(targetArg))
    {
        throw new ArgumentException("No se detectó la red del router. Especifica --target.");
    }

    var targets = NetworkParser.ParseTargets(targetArg);
    var ports = string.IsNullOrWhiteSpace(portsArg)
        ? NetworkParser.DefaultCommonPorts
        : NetworkParser.ParsePorts(portsArg);

    return new ScanOptions(targetArg, gatewayIp, localHost, targets, ports, timeoutMs, concurrency, scanAll, json);
}

static void PrintTable(ScanSummary summary)
{
    Console.WriteLine();
    Console.WriteLine($"{"IP",-16} {"MAC",-18} {"Estado",-14} {"RTT",-7} {"Nombre / Dispositivo",-34} {"Puertos abiertos"}");
    Console.WriteLine(new string('-', 122));

    foreach (var host in summary.Hosts)
    {
        var rtt = host.RoundtripTimeMs >= 0 ? $"{host.RoundtripTimeMs} ms" : "-";
        var displayName = FormatDeviceDisplay(host.HostName, host.DeviceType);
        if (displayName.Length > 33) displayName = displayName[..30] + "...";

        var ports = host.OpenPorts.Count == 0
            ? "Ninguno"
            : string.Join(", ", host.OpenPorts.Select(p => $"{p.Port}/{p.ServiceName}"));

        Console.WriteLine($"{host.Address,-16} {host.MacAddress,-18} {host.State,-14} {rtt,-7} {displayName,-34} {ports}");
    }

    var elapsed = (summary.CompletedAtUtc - summary.StartedAtUtc).TotalSeconds;
    Console.WriteLine();
    Console.WriteLine($"Resumen: {summary.AliveHostsCount} dispositivos detectados (de {summary.TotalHostsScanned} IPs) | {summary.TotalOpenPortsFound} puertos abiertos | {elapsed:F2}s");
}

static string FormatDeviceDisplay(string? hostName, string deviceType)
{
    var cleanHost = string.IsNullOrWhiteSpace(hostName) ? null : hostName.Split('.')[0];
    return (cleanHost, deviceType) switch
    {
        (not null, not "Dispositivo desconocido") => $"{cleanHost} ({deviceType})",
        (not null, _) => cleanHost,
        (null, _) => deviceType
    };
}

sealed record LocalHostInfo(IPAddress Ip, string Mac);
sealed record ScanOptions(string TargetLabel, string? GatewayIp, LocalHostInfo? LocalHost, IReadOnlyList<IPAddress> Targets, IReadOnlyList<int> Ports, int TimeoutMs, int MaxConcurrency, bool ScanUnresponsiveHosts, bool OutputJson);
sealed record OpenPortInfo(int Port, string ServiceName);
sealed record HostReport(string Address, string MacAddress, string State, long RoundtripTimeMs, string? HostName, string DeviceType, IReadOnlyList<OpenPortInfo> OpenPorts);
sealed record ScanSummary(DateTimeOffset StartedAtUtc, DateTimeOffset CompletedAtUtc, string? GatewayIp, int TotalHostsScanned, int AliveHostsCount, int TotalOpenPortsFound, IReadOnlyList<HostReport> Hosts);

static class DeviceIdentifier
{
    // Prefijos MAC (OUI) comunes en redes domésticas/oficina
    private static readonly Dictionary<string, string> OuiVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        ["00:1A:79"] = "Apple", ["00:1C:B3"] = "Apple", ["00:25:00"] = "Apple", ["28:CF:E9"] = "Apple",
        ["3C:15:C2"] = "Apple", ["58:55:CA"] = "Apple", ["A4:83:E7"] = "Apple", ["F0:18:98"] = "Apple",
        ["00:16:32"] = "Samsung", ["00:21:19"] = "Samsung", ["24:4B:81"] = "Samsung", ["50:01:BB"] = "Samsung",
        ["84:25:DB"] = "Samsung", ["BC:14:85"] = "Samsung", ["CC:07:AB"] = "Samsung",
        ["B8:27:EB"] = "Raspberry Pi", ["DC:A6:32"] = "Raspberry Pi", ["E4:5F:01"] = "Raspberry Pi", ["2C:CF:67"] = "Raspberry Pi",
        ["24:0A:C4"] = "Espressif IoT", ["30:AE:A4"] = "Espressif IoT", ["84:CC:A8"] = "Espressif IoT", ["EC:FA:BC"] = "Espressif IoT",
        ["00:1B:63"] = "Intel", ["3C:97:0E"] = "Intel", ["8C:8D:28"] = "Intel", ["A4:C4:94"] = "Intel",
        ["00:0D:3A"] = "Microsoft/Xbox", ["7C:ED:8D"] = "Microsoft/Xbox", ["98:5F:D3"] = "Microsoft/Xbox",
        ["00:04:1F"] = "Sony/PlayStation", ["00:D9:D1"] = "Sony/PlayStation", ["28:0D:FC"] = "Sony/PlayStation", ["78:C8:81"] = "Sony/PlayStation",
        ["00:09:BF"] = "Nintendo", ["00:1B:EA"] = "Nintendo", ["58:BD:A3"] = "Nintendo", ["98:B6:E9"] = "Nintendo",
        ["18:B4:30"] = "Google Nest", ["54:60:09"] = "Google Chromecast", ["F4:F5:D8"] = "Google",
        ["00:11:32"] = "Synology NAS", ["90:09:D0"] = "Synology NAS",
        ["00:08:9B"] = "QNAP NAS", ["24:5E:BE"] = "QNAP NAS",
        ["50:C7:BF"] = "TP-Link", ["B0:BE:76"] = "TP-Link", ["C0:06:C3"] = "TP-Link",
        ["18:E8:29"] = "Ubiquiti", ["74:83:C2"] = "Ubiquiti", ["F0:9F:C2"] = "Ubiquiti",
        ["00:1E:06"] = "Xiaomi", ["28:6C:07"] = "Xiaomi", ["64:09:80"] = "Xiaomi", ["78:11:DC"] = "Xiaomi",
        ["00:50:56"] = "VMware VM", ["00:0C:29"] = "VMware VM", ["08:00:27"] = "VirtualBox VM", ["00:15:5D"] = "Hyper-V VM"
    };

    public static async Task<string?> ResolveHostNameAsync(IPAddress ip, bool isLocal, CancellationToken ct)
    {
        if (isLocal)
        {
            return Environment.MachineName;
        }

        // 1. Intentar DNS inverso con timeout estricto de 300ms
        var dnsName = await QueryReverseDnsAsync(ip, 300, ct);
        if (!string.IsNullOrWhiteSpace(dnsName)) return dnsName;

        // 2. Fallback a consulta NetBIOS (UDP 137) muy efectiva en redes Windows/Samba
        return await QueryNetBiosNameAsync(ip, 250, ct);
    }

    public static string IdentifyDeviceLabel(string? mac, string? hostName, IReadOnlyList<OpenPortInfo> openPorts, bool isGateway, bool isLocal)
    {
        if (isLocal) return "PC Local";
        if (isGateway) return "Router / Gateway";

        var portSet = openPorts.Select(p => p.Port).ToHashSet();

        // Huellas por puertos específicos
        if (portSet.Contains(62078)) return "iPhone / iPad";
        if (portSet.Contains(8008) || portSet.Contains(8009)) return "Chromecast / Google TV";
        if (portSet.Contains(9100) || portSet.Contains(631)) return "Impresora de red";
        if (portSet.Contains(5000) && (portSet.Contains(445) || portSet.Contains(548))) return "Servidor NAS";
        if (portSet.Contains(3389)) return "PC Windows";
        if (portSet.Contains(548)) return "Mac";

        // Huellas por prefijo MAC (OUI)
        if (!string.IsNullOrWhiteSpace(mac) && mac.Length >= 8)
        {
            var oui = mac[..8];
            if (OuiVendors.TryGetValue(oui, out var vendor))
            {
                return vendor;
            }

            // Detección de MAC aleatoria/privada (bit localmente administrado: segundo dígito hex es 2, 6, A o E)
            var secondChar = char.ToUpperInvariant(mac[1]);
            if (secondChar is '2' or '6' or 'A' or 'E')
            {
                return "Móvil / MAC Privada";
            }
        }

        // Huellas genéricas por combinación de puertos
        if (portSet.Contains(445) || portSet.Contains(139)) return "Equipo Windows / Samba";
        if (portSet.Contains(22) && (portSet.Contains(80) || portSet.Contains(443))) return "Servidor Linux / Homelab";
        if (portSet.Contains(22)) return "Host Linux / SSH";
        if (portSet.Contains(80) || portSet.Contains(443)) return "Dispositivo Web / IoT";

        return "Dispositivo desconocido";
    }

    private static async Task<string?> QueryReverseDnsAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);

        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), timeoutCts.Token);
            if (!string.IsNullOrWhiteSpace(entry.HostName) && entry.HostName != ip.ToString())
            {
                return entry.HostName;
            }
        }
        catch
        {
            // Ignorar timeout o ausencia de registro PTR
        }

        return null;
    }

    private static async Task<string?> QueryNetBiosNameAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        // Paquete estándar NBSTAT (Node Status Request) UDP puerto 137
        byte[] request =
        [
            0x82, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
            0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21,
            0x00, 0x01
        ];

        using var udp = new UdpClient(AddressFamily.InterNetwork);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);

        try
        {
            await udp.SendAsync(request, new IPEndPoint(ip, 137), timeoutCts.Token);
            var response = await udp.ReceiveAsync(timeoutCts.Token);
            var buffer = response.Buffer;

            // La respuesta NBSTAT contiene el número de nombres en el byte 56, seguido de entradas de 18 bytes
            if (buffer.Length > 57)
            {
                int nameCount = buffer[56];
                int offset = 57;

                for (int i = 0; i < nameCount && offset + 18 <= buffer.Length; i++)
                {
                    var name = Encoding.ASCII.GetString(buffer, offset, 15).Trim();
                    byte suffix = buffer[offset + 15];
                    byte flags = buffer[offset + 16];
                    bool isGroup = (flags & 0x80) != 0;

                    // Sufijo 0x00 sin flag de grupo corresponde al nombre único de la estación de trabajo
                    if (suffix == 0x00 && !isGroup && !string.IsNullOrWhiteSpace(name))
                    {
                        return name;
                    }
                    offset += 18;
                }
            }
        }
        catch
        {
            // El host no responde NetBIOS
        }

        return null;
    }
}

static class NetworkParser
{
    public static IReadOnlyList<int> DefaultCommonPorts { get; } =
        [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 548, 587, 631, 993, 995, 1433, 3306, 3389, 5000, 5432, 5900, 6379, 8008, 8009, 8080, 8443, 9100, 27017, 62078];

    public static (string Cidr, string Gateway, LocalHostInfo LocalHost)? DetectRouterNetwork()
    {
        var candidates = NetworkInterface.GetAllNetworkInterfaces()
            .Where(i => i.OperationalStatus == OperationalStatus.Up &&
                        i.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        i.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .OrderByDescending(i => i.NetworkInterfaceType is NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet);

        foreach (var iface in candidates)
        {
            var props = iface.GetIPProperties();
            var gateway = props.GatewayAddresses
                .Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));

            if (gateway is null) continue;

            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask is null || ua.IPv4Mask.Equals(IPAddress.Any)) continue;
                var maskVal = ToUInt32(ua.IPv4Mask);
                var netVal = ToUInt32(ua.Address) & maskVal;
                var prefix = CountBits(maskVal);

                var macBytes = iface.GetPhysicalAddress().GetAddressBytes();
                var macStr = macBytes.Length == 6
                    ? string.Join(":", macBytes.Select(b => b.ToString("X2")))
                    : "00:00:00:00:00:00";

                return ($"{FromUInt32(netVal)}/{prefix}", gateway.ToString(), new LocalHostInfo(ua.Address, macStr));
            }
        }

        return null;
    }

    public static IReadOnlyList<IPAddress> ParseTargets(string input)
    {
        var results = new List<IPAddress>();
        var seen = new HashSet<uint>();

        foreach (var token in input.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            IEnumerable<IPAddress> batch = token.Contains('/')
                ? ParseCidr(token)
                : token.Contains('-') ? ParseRange(token) : [ParseIpv4(token)];

            foreach (var ip in batch)
            {
                if (seen.Add(ToUInt32(ip))) results.Add(ip);
            }
        }

        return results.Count > 0 ? results : throw new ArgumentException("No se encontraron IPs válidas.");
    }

    public static IReadOnlyList<int> ParsePorts(string input)
    {
        var ports = new SortedSet<int>();
        foreach (var token in input.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token.Contains('-'))
            {
                var parts = token.Split('-', StringSplitOptions.TrimEntries);
                if (parts.Length != 2 || !int.TryParse(parts[0], out var start) || !int.TryParse(parts[1], out var end) || start < 1 || end > 65535 || start > end)
                    throw new ArgumentException($"Rango de puertos inválido: {token}");
                for (var p = start; p <= end; p++) ports.Add(p);
            }
            else
            {
                if (!int.TryParse(token, out var port) || port < 1 || port > 65535)
                    throw new ArgumentException($"Puerto inválido: {token}");
                ports.Add(port);
            }
        }
        return [.. ports];
    }

    private static IEnumerable<IPAddress> ParseCidr(string cidr)
    {
        var parts = cidr.Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length != 2 || !int.TryParse(parts[1], out var prefix) || prefix < 0 || prefix > 32)
            throw new ArgumentException($"CIDR inválido: {cidr}");

        var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        var network = ToUInt32(ParseIpv4(parts[0])) & mask;
        var broadcast = network | ~mask;
        if ((long)broadcast - network + 1 > 65536)
            throw new ArgumentException($"El rango {cidr} supera el límite de 65536 hosts.");

        var start = prefix >= 31 ? network : network + 1;
        var end = prefix >= 31 ? broadcast : broadcast - 1;
        for (var i = start; i <= end; i++) yield return FromUInt32(i);
    }

    private static IEnumerable<IPAddress> ParseRange(string range)
    {
        var parts = range.Split('-', StringSplitOptions.TrimEntries);
        if (parts.Length != 2) throw new ArgumentException($"Rango IP inválido: {range}");
        var start = ToUInt32(ParseIpv4(parts[0]));
        var end = ToUInt32(ParseIpv4(parts[1]));
        if (start > end || (long)end - start + 1 > 65536)
            throw new ArgumentException($"Rango IP inválido o demasiado grande: {range}");
        for (var i = start; i <= end; i++) yield return FromUInt32(i);
    }

    private static IPAddress ParseIpv4(string raw) =>
        IPAddress.TryParse(raw, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork
            ? ip
            : throw new ArgumentException($"IPv4 inválida: {raw}");

    public static uint ToUInt32(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
        return BitConverter.ToUInt32(bytes, 0);
    }

    private static IPAddress FromUInt32(uint value)
    {
        var bytes = BitConverter.GetBytes(value);
        if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
        return new IPAddress(bytes);
    }

    private static int CountBits(uint mask)
    {
        var count = 0;
        while (mask != 0) { count += (int)(mask & 1); mask >>= 1; }
        return count;
    }
}
