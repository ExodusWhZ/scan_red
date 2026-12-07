using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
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

    // 1. Barrido ICMP para despertar dispositivos y poblar la caché ARP del sistema
    var pingTasks = options.Targets.Select(async ip =>
    {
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

    var pingResults = (await Task.WhenAll(pingTasks))
        .OrderBy(h => NetworkParser.ToUInt32(h.Address))
        .ToList();

    // 2. Leer tabla ARP para detectar dispositivos que bloquean ICMP ping
    var arpTable = await ReadArpTableAsync(ct);

    var candidates = pingResults
        .Where(h => options.ScanUnresponsiveHosts || h.IsPingAlive || arpTable.ContainsKey(h.Address.ToString()))
        .ToList();

    var reports = new List<HostReport>(candidates.Count);

    foreach (var host in candidates)
    {
        var ipText = host.Address.ToString();
        arpTable.TryGetValue(ipText, out var mac);
        var hostName = await ResolveHostNameAsync(host.Address, ct);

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

        var openPorts = (await Task.WhenAll(portTasks))
            .Where(p => p is not null)
            .Select(p => p!)
            .OrderBy(p => p.Port)
            .ToList();

        var isDetected = host.IsPingAlive || mac is not null || openPorts.Count > 0;
        if (isDetected)
        {
            var state = host.IsPingAlive ? "Ping + ARP" : (mac is not null ? "ARP (sin ping)" : "Puerto TCP");
            if (options.GatewayIp is not null && ipText == options.GatewayIp)
            {
                state = "Router";
            }

            reports.Add(new HostReport(ipText, mac ?? "-", state, host.Rtt, hostName, openPorts));
        }
    }

    return new ScanSummary(
        startedAt,
        DateTimeOffset.UtcNow,
        options.GatewayIp,
        pingResults.Count,
        reports.Count,
        reports.Sum(r => r.OpenPorts.Count),
        reports);
}

static async Task<Dictionary<string, string>> ReadArpTableAsync(CancellationToken ct)
{
    var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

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

            if (macStr == "FF:FF:FF:FF:FF:FF" || !IPAddress.TryParse(ipStr, out var ip)) continue;
            var firstOctet = ip.GetAddressBytes()[0];
            if (firstOctet >= 224) continue; // Ignorar multicast y broadcast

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

static async Task<string?> ResolveHostNameAsync(IPAddress ip, CancellationToken ct)
{
    try
    {
        var entry = await Dns.GetHostEntryAsync(ip.ToString(), ct);
        return string.IsNullOrWhiteSpace(entry.HostName) ? null : entry.HostName;
    }
    catch (SocketException)
    {
        return null;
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
    587 => "SMTP-Sub",
    993 => "IMAPS",
    995 => "POP3S",
    1433 => "MSSQL",
    3306 => "MySQL",
    3389 => "RDP",
    5432 => "PostgreSQL",
    5900 => "VNC",
    6379 => "Redis",
    8008 => "Chromecast",
    8009 => "Cast",
    8080 => "HTTP-Alt",
    8443 => "HTTPS-Alt",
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
    if (string.IsNullOrWhiteSpace(targetArg))
    {
        var detected = NetworkParser.DetectRouterNetwork();
        if (detected is null)
            throw new ArgumentException("No se detectó la red del router. Especifica --target.");

        targetArg = detected.Value.Cidr;
        gatewayIp = detected.Value.Gateway;
    }

    var targets = NetworkParser.ParseTargets(targetArg);
    var ports = string.IsNullOrWhiteSpace(portsArg)
        ? NetworkParser.DefaultCommonPorts
        : NetworkParser.ParsePorts(portsArg);

    return new ScanOptions(targetArg, gatewayIp, targets, ports, timeoutMs, concurrency, scanAll, json);
}

static void PrintTable(ScanSummary summary)
{
    Console.WriteLine();
    Console.WriteLine($"{"IP",-16} {"MAC",-18} {"Estado",-15} {"RTT",-7} {"Hostname",-24} {"Puertos abiertos"}");
    Console.WriteLine(new string('-', 105));

    foreach (var host in summary.Hosts)
    {
        var rtt = host.RoundtripTimeMs >= 0 ? $"{host.RoundtripTimeMs} ms" : "-";
        var name = string.IsNullOrWhiteSpace(host.HostName) ? "-" : host.HostName;
        var ports = host.OpenPorts.Count == 0
            ? "Ninguno"
            : string.Join(", ", host.OpenPorts.Select(p => $"{p.Port}/{p.ServiceName}"));

        Console.WriteLine($"{host.Address,-16} {host.MacAddress,-18} {host.State,-15} {rtt,-7} {name,-24} {ports}");
    }

    var elapsed = (summary.CompletedAtUtc - summary.StartedAtUtc).TotalSeconds;
    Console.WriteLine();
    Console.WriteLine($"Resumen: {summary.AliveHostsCount} dispositivos detectados (de {summary.TotalHostsScanned} IPs) | {summary.TotalOpenPortsFound} puertos abiertos | {elapsed:F2}s");
}

sealed record ScanOptions(string TargetLabel, string? GatewayIp, IReadOnlyList<IPAddress> Targets, IReadOnlyList<int> Ports, int TimeoutMs, int MaxConcurrency, bool ScanUnresponsiveHosts, bool OutputJson);
sealed record OpenPortInfo(int Port, string ServiceName);
sealed record HostReport(string Address, string MacAddress, string State, long RoundtripTimeMs, string? HostName, IReadOnlyList<OpenPortInfo> OpenPorts);
sealed record ScanSummary(DateTimeOffset StartedAtUtc, DateTimeOffset CompletedAtUtc, string? GatewayIp, int TotalHostsScanned, int AliveHostsCount, int TotalOpenPortsFound, IReadOnlyList<HostReport> Hosts);

static class NetworkParser
{
    public static IReadOnlyList<int> DefaultCommonPorts { get; } =
        [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8008, 8009, 8080, 8443, 27017, 62078];

    public static (string Cidr, string Gateway)? DetectRouterNetwork()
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
                return ($"{FromUInt32(netVal)}/{prefix}", gateway.ToString());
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