#:property PublishAot=false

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
const int DefaultWebPort = 5050;

if (args.Any(a => a is "-h" or "--help"))
{
    Console.WriteLine("""
    NetScanner - Escáner de red local y gestión de dispositivos (C# / .NET)

    Uso:
      dotnet run escaner_v3.cs -- [opciones]

    Opciones:
      -t, --target <objetivo>   IP, rango (192.168.1.1-192.168.1.50) o CIDR (192.168.1.0/24).
                                Si se omite, detecta la red física conectada al router.
      -p, --ports <puertos>     Puertos o rangos (ej. 22,80,443,8000-8100).
      -T, --timeout <ms>        Timeout por sonda en ms (por defecto: 500).
      -c, --concurrency <n>     Sondas simultáneas (por defecto: 128).
          --all-hosts           Escanea puertos en todas las IPs aunque no estén en ARP ni ping.
          --json                Muestra el resultado en formato JSON en consola y sale.
          --cli                 Ejecuta solo en consola sin abrir la interfaz web.
          --web-port <puerto>   Puerto para la interfaz HTTP (por defecto: 5050).
      -h, --help                Muestra esta ayuda.
    """);
    return 0;
}

try
{
    var options = ParseCliOptions(args, DefaultTimeoutMs, DefaultConcurrency, DefaultWebPort);

    using var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cts.Cancel();
    };

    if (options.OutputJson || options.CliOnly)
    {
        if (!options.OutputJson)
        {
            var routerText = options.GatewayIp is not null ? $" | Router: {options.GatewayIp}" : string.Empty;
            Console.WriteLine($"Red: {options.TargetLabel}{routerText}");
            Console.WriteLine($"Escaneando {options.Targets.Count} IP(s) y {options.Ports.Count} puerto(s)...");
        }

        var summary = await NetworkScanner.RunScanAsync(options, cts.Token);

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

    // Modo Web por defecto: inicia servidor HTTP y abre el navegador
    var kicker = new DeviceKicker(options.GatewayIp);
    await WebDashboardServer.RunAsync(options, kicker, cts.Token);
    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Operación cancelada por el usuario.");
    return 130;
}
catch (Exception ex) when (ex is ArgumentException or ArgumentOutOfRangeException)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    return 1;
}

static ScanOptions ParseCliOptions(string[] args, int defaultTimeout, int defaultConcurrency, int defaultWebPort)
{
    string? targetArg = null;
    string? portsArg = null;
    var timeoutMs = defaultTimeout;
    var concurrency = defaultConcurrency;
    var webPort = defaultWebPort;
    var scanAll = false;
    var json = false;
    var cliOnly = false;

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
            case "--web-port":
                if (i + 1 >= args.Length || !int.TryParse(args[++i], out webPort) || webPort is < 1 or > 65535)
                    throw new ArgumentException("Puerto web inválido.");
                break;
            case "--all-hosts":
                scanAll = true;
                break;
            case "--json":
                json = true;
                break;
            case "--cli":
                cliOnly = true;
                break;
            default:
                throw new ArgumentException($"Opción desconocida: {args[i]}");
        }
    }

    string? gatewayIp = null;
    LocalHostInfo? localHost = null;
    string? interfaceName = null;

    var detected = NetworkParser.DetectRouterNetwork();
    if (detected is not null)
    {
        localHost = detected.Value.LocalHost;
        gatewayIp = detected.Value.Gateway;
        interfaceName = detected.Value.InterfaceName;
        if (string.IsNullOrWhiteSpace(targetArg))
        {
            targetArg = detected.Value.Cidr;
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

    return new ScanOptions(targetArg, gatewayIp, interfaceName, localHost, targets, ports, timeoutMs, concurrency, webPort, scanAll, json, cliOnly);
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
sealed record ScanOptions(string TargetLabel, string? GatewayIp, string? InterfaceName, LocalHostInfo? LocalHost, IReadOnlyList<IPAddress> Targets, IReadOnlyList<int> Ports, int TimeoutMs, int MaxConcurrency, int WebPort, bool ScanUnresponsiveHosts, bool OutputJson, bool CliOnly);
sealed record OpenPortInfo(int Port, string ServiceName);
sealed record HostReport(string Address, string MacAddress, string State, long RoundtripTimeMs, string? HostName, string DeviceType, bool IsLocal, bool IsGateway, IReadOnlyList<OpenPortInfo> OpenPorts);
sealed record ScanSummary(DateTimeOffset StartedAtUtc, DateTimeOffset CompletedAtUtc, string? GatewayIp, int TotalHostsScanned, int AliveHostsCount, int TotalOpenPortsFound, IReadOnlyList<HostReport> Hosts);
sealed record KickRequest(string Ip, string Mac, string Mode, string? RouterHost, string? RouterUser, string? RouterCommandTemplate);
sealed record KickStatus(string Ip, string Mac, string Mode, string Message, DateTimeOffset StartedAtUtc);

// ============================================================================
// MOTOR DE ESCANEO DE RED
// ============================================================================
static class NetworkScanner
{
    public static async Task<ScanSummary> RunScanAsync(ScanOptions options, CancellationToken ct)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = options.MaxConcurrency,
            CancellationToken = ct
        };

        var pingResults = new ConcurrentBag<(IPAddress Address, bool IsPingAlive, long Rtt)>();

        await Parallel.ForEachAsync(options.Targets, parallelOptions, async (ip, token) =>
        {
            if (options.LocalHost is not null && ip.Equals(options.LocalHost.Ip))
            {
                pingResults.Add((ip, true, 0L));
                return;
            }

            var (isAlive, rtt) = await PingAsync(ip, options.TimeoutMs, token);
            pingResults.Add((ip, isAlive, rtt));
        });

        var arpTable = await ReadArpTableAsync(ct);
        if (options.LocalHost is not null)
        {
            arpTable[options.LocalHost.Ip.ToString()] = options.LocalHost.Mac;
        }

        var candidates = pingResults
            .Where(h => options.ScanUnresponsiveHosts || h.IsPingAlive || arpTable.ContainsKey(h.Address.ToString()))
            .ToList();

        var reportsBag = new ConcurrentBag<HostReport>();

        await Parallel.ForEachAsync(candidates, parallelOptions, async (host, token) =>
        {
            var ipText = host.Address.ToString();
            var isLocal = options.LocalHost is not null && host.Address.Equals(options.LocalHost.Ip);
            var isGateway = options.GatewayIp is not null && ipText == options.GatewayIp;

            arpTable.TryGetValue(ipText, out var mac);

            var openPortsBag = new ConcurrentBag<OpenPortInfo>();
            var portParallelOptions = new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Min(32, options.MaxConcurrency),
                CancellationToken = token
            };

            var hostNameTask = DeviceIdentifier.ResolveHostNameAsync(host.Address, isLocal, token);

            await Parallel.ForEachAsync(options.Ports, portParallelOptions, async (port, pToken) =>
            {
                if (await IsPortOpenAsync(host.Address, port, options.TimeoutMs, pToken))
                {
                    openPortsBag.Add(new OpenPortInfo(port, IdentifyService(port)));
                }
            });

            var hostName = await hostNameTask;
            var openPorts = openPortsBag.OrderBy(p => p.Port).ToList();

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
                isLocal,
                isGateway,
                openPorts));
        });

        var orderedReports = reportsBag
            .OrderBy(r => NetworkParser.ToUInt32(IPAddress.Parse(r.Address)))
            .ToList();

        return new ScanSummary(
            startedAt,
            DateTimeOffset.UtcNow,
            options.GatewayIp,
            pingResults.Count,
            orderedReports.Count,
            orderedReports.Sum(r => r.OpenPorts.Count),
            orderedReports);
    }

    private static async Task<Dictionary<string, string>> ReadArpTableAsync(CancellationToken ct)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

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
            catch { }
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
        catch { }

        return map;
    }

    private static async Task<(bool IsAlive, long RttMs)> PingAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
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

    private static async Task<bool> IsPortOpenAsync(IPAddress ip, int port, int timeoutMs, CancellationToken ct)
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

    private static string IdentifyService(int port) => port switch
    {
        21 => "FTP", 22 => "SSH", 23 => "Telnet", 25 => "SMTP", 53 => "DNS",
        80 => "HTTP", 110 => "POP3", 135 => "RPC", 139 => "NetBIOS", 143 => "IMAP",
        443 => "HTTPS", 445 => "SMB", 548 => "AFP", 587 => "SMTP-Sub", 631 => "IPP-Print",
        993 => "IMAPS", 995 => "POP3S", 1433 => "MSSQL", 3306 => "MySQL", 3389 => "RDP",
        5000 => "UPnP/Synology", 5432 => "PostgreSQL", 5900 => "VNC", 6379 => "Redis",
        8008 => "Chromecast", 8009 => "Cast", 8080 => "HTTP-Alt", 8443 => "HTTPS-Alt",
        9100 => "Printer-RAW", 27017 => "MongoDB", 62078 => "iPhone-Sync",
        _ => "Unknown"
    };
}

// ============================================================================
// MOTOR DE EXPULSIÓN / BLOQUEO DE DISPOSITIVOS
// ============================================================================
sealed class DeviceKicker(string? gatewayIp)
{
    private readonly ConcurrentDictionary<string, (CancellationTokenSource Cts, KickStatus Status)> _activeBlocks = new();

    public IReadOnlyCollection<KickStatus> GetActiveBlocks() => [.. _activeBlocks.Values.Select(v => v.Status)];

    public async Task<(bool Success, string Message)> KickAsync(KickRequest req, string? interfaceName)
    {
        if (string.IsNullOrWhiteSpace(req.Ip))
            return (false, "IP inválida.");

        if (req.Ip == gatewayIp)
            return (false, "No puedes expulsar al propio router/gateway.");

        StopKick(req.Ip);

        if (req.Mode == "router-ssh")
        {
            if (string.IsNullOrWhiteSpace(req.Mac) || req.Mac == "-")
                return (false, "Se requiere dirección MAC para bloquear en el router.");

            var host = string.IsNullOrWhiteSpace(req.RouterHost) ? gatewayIp : req.RouterHost;
            var user = string.IsNullOrWhiteSpace(req.RouterUser) ? "root" : req.RouterUser;
            var cmdTemplate = string.IsNullOrWhiteSpace(req.RouterCommandTemplate)
                ? "hostapd_cli disassociate {MAC} && hostapd_cli deny_acl ADD_MAC {MAC}"
                : req.RouterCommandTemplate;

            var remoteCmd = cmdTemplate
                .Replace("{MAC}", req.Mac, StringComparison.OrdinalIgnoreCase)
                .Replace("{IP}", req.Ip, StringComparison.OrdinalIgnoreCase);

            try
            {
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = "ssh",
                    Arguments = $"-o StrictHostKeyChecking=no -o ConnectTimeout=5 {user}@{host} \"{remoteCmd}\"",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                });

                if (proc is null)
                    return (false, "No se pudo iniciar el cliente SSH.");

                await proc.WaitForExitAsync();
                var err = await proc.StandardError.ReadToEndAsync();

                if (proc.ExitCode != 0)
                    return (false, $"Error SSH en router ({proc.ExitCode}): {err.Trim()}");

                var status = new KickStatus(req.Ip, req.Mac, "Router ACL", "Bloqueado vía SSH en el router", DateTimeOffset.UtcNow);
                _activeBlocks[req.Ip] = (new CancellationTokenSource(), status);
                return (true, $"Dispositivo {req.Ip} ({req.Mac}) expulsado mediante el router.");
            }
            catch (Exception ex)
            {
                return (false, $"Fallo al ejecutar SSH: {ex.Message}");
            }
        }

        if (string.IsNullOrWhiteSpace(gatewayIp))
            return (false, "No se detectó IP del router para realizar el corte ARP.");

        var cts = new CancellationTokenSource();

        if (OperatingSystem.IsLinux())
        {
            if (!IsCommandAvailable("arpspoof"))
                return (false, "Falta 'arpspoof' en Linux. Instálalo con: sudo apt install dsniff (y ejecuta con sudo).");

            var ifaceArg = string.IsNullOrWhiteSpace(interfaceName) ? "" : $"-i {interfaceName}";
            _ = RunBackgroundProcessAsync("arpspoof", $"{ifaceArg} -t {req.Ip} {gatewayIp}", cts.Token);
            _ = RunBackgroundProcessAsync("arpspoof", $"{ifaceArg} -t {gatewayIp} {req.Ip}", cts.Token);

            var status = new KickStatus(req.Ip, req.Mac, "ARP Spoof (Linux)", "Cortando tráfico hacia el gateway", DateTimeOffset.UtcNow);
            _activeBlocks[req.Ip] = (cts, status);
            return (true, $"Corte de conexión iniciado para {req.Ip}.");
        }

        return (false, "En Windows C# requiere Npcap/SharpPcap para enviar tramas ARP de capa 2. Usa el modo 'Router SSH' o ejecuta en Linux con dsniff.");
    }

    public bool StopKick(string ip)
    {
        if (_activeBlocks.TryRemove(ip, out var entry))
        {
            entry.Cts.Cancel();
            entry.Cts.Dispose();
            return true;
        }
        return false;
    }

    private static bool IsCommandAvailable(string cmd)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "which",
                Arguments = cmd,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });
            p?.WaitForExit();
            return p?.ExitCode == 0;
        }
        catch { return false; }
    }

    private static async Task RunBackgroundProcessAsync(string fileName, string arguments, CancellationToken ct)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            });

            if (proc is null) return;

            using (ct.Register(() => { try { proc.Kill(true); } catch { } }))
            {
                await proc.WaitForExitAsync(ct);
            }
        }
        catch { }
    }
}

// ============================================================================
// SERVIDOR HTTP EMBEBIDO Y DASHBOARD WEB
// ============================================================================
static class WebDashboardServer
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public static async Task RunAsync(ScanOptions options, DeviceKicker kicker, CancellationToken ct)
    {
        var url = $"http://localhost:{options.WebPort}/";
        using var listener = new HttpListener();
        listener.Prefixes.Add(url);
        listener.Start();

        Console.WriteLine($"Panel web activo en: {url}");
        Console.WriteLine("Presiona Ctrl+C para detener el servidor.");

        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch
        {
            Console.WriteLine($"Abre manualmente en tu navegador: {url}");
        }

        using (ct.Register(() => listener.Stop()))
        {
            while (!ct.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await listener.GetContextAsync();
                }
                catch when (ct.IsCancellationRequested)
                {
                    break;
                }

                _ = Task.Run(() => HandleRequestAsync(ctx, options, kicker, ct), ct);
            }
        }
    }

    private static async Task HandleRequestAsync(HttpListenerContext ctx, ScanOptions options, DeviceKicker kicker, CancellationToken ct)
    {
        var req = ctx.Request;
        var res = ctx.Response;
        var path = req.Url?.AbsolutePath ?? "/";

        try
        {
            if (path == "/" && req.HttpMethod == "GET")
            {
                var bytes = Encoding.UTF8.GetBytes(HtmlTemplate);
                res.ContentType = "text/html; charset=utf-8";
                res.ContentLength64 = bytes.Length;
                await res.OutputStream.WriteAsync(bytes, ct);
            }
            else if (path == "/api/scan" && req.HttpMethod == "GET")
            {
                var summary = await NetworkScanner.RunScanAsync(options, ct);
                var payload = new
                {
                    summary,
                    activeBlocks = kicker.GetActiveBlocks()
                };
                await WriteJsonAsync(res, 200, payload, ct);
            }
            else if (path == "/api/kick" && req.HttpMethod == "POST")
            {
                using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                var body = await reader.ReadToEndAsync(ct);
                var kickReq = JsonSerializer.Deserialize<KickRequest>(body, JsonOpts);

                if (kickReq is null)
                {
                    await WriteJsonAsync(res, 400, new { success = false, message = "Petición inválida." }, ct);
                    return;
                }

                var (success, message) = await kicker.KickAsync(kickReq, options.InterfaceName);
                await WriteJsonAsync(res, success ? 200 : 400, new { success, message, activeBlocks = kicker.GetActiveBlocks() }, ct);
            }
            else if (path == "/api/unkick" && req.HttpMethod == "POST")
            {
                using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
                var body = await reader.ReadToEndAsync(ct);
                var doc = JsonDocument.Parse(body);
                var ip = doc.RootElement.GetProperty("ip").GetString() ?? "";

                var stopped = kicker.StopKick(ip);
                await WriteJsonAsync(res, 200, new
                {
                    success = stopped,
                    message = stopped ? $"Bloqueo levantado para {ip}." : "El dispositivo no estaba bloqueado.",
                    activeBlocks = kicker.GetActiveBlocks()
                }, ct);
            }
            else
            {
                res.StatusCode = 404;
            }
        }
        catch (Exception ex)
        {
            await WriteJsonAsync(res, 500, new { success = false, message = ex.Message }, ct);
        }
        finally
        {
            res.Close();
        }
    }

    private static async Task WriteJsonAsync(HttpListenerResponse res, int statusCode, object data, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(data, JsonOpts);
        var bytes = Encoding.UTF8.GetBytes(json);
        res.StatusCode = statusCode;
        res.ContentType = "application/json; charset=utf-8";
        res.ContentLength64 = bytes.Length;
        await res.OutputStream.WriteAsync(bytes, ct);
    }

    private const string HtmlTemplate = """
    <!DOCTYPE html>
    <html lang="es">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>NetScanner - Control de Red Local</title>
      <style>
        :root {
          --bg: #0f172a; --card: #1e293b; --border: #334155;
          --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8;
          --danger: #ef4444; --danger-hover: #dc2626; --success: #22c55e;
        }
        * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
        body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
        .container { max-width: 1200px; margin: 0 auto; }
        header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 12px; }
        h1 { margin: 0; font-size: 1.5rem; }
        .meta { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
        .controls { display: flex; gap: 10px; align-items: center; }
        button {
          background: var(--accent); color: #0f172a; border: none; padding: 10px 16px;
          border-radius: 8px; font-weight: 600; cursor: pointer; transition: 0.15s;
        }
        button:disabled { opacity: 0.5; cursor: not-allowed; }
        button.danger { background: var(--danger); color: white; padding: 6px 12px; font-size: 0.85rem; }
        button.danger:hover { background: var(--danger-hover); }
        button.restore { background: var(--success); color: #052e16; padding: 6px 12px; font-size: 0.85rem; }
        .config-bar {
          background: var(--card); border: 1px solid var(--border); border-radius: 10px;
          padding: 14px; margin-bottom: 18px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
        }
        .config-bar label { font-size: 0.85rem; color: var(--muted); display: flex; flex-direction: column; gap: 4px; }
        select, input {
          background: var(--bg); border: 1px solid var(--border); color: var(--text);
          padding: 7px 10px; border-radius: 6px; font-size: 0.85rem;
        }
        .table-wrap { background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; text-align: left; }
        th, td { padding: 12px 14px; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
        th { color: var(--muted); font-weight: 600; background: rgba(15,23,42,0.4); }
        tr:last-child td { border-bottom: none; }
        .badge { padding: 3px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: #334155; }
        .badge.blocked { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid var(--danger); }
        .ports { font-family: monospace; font-size: 0.82rem; color: #cbd5e1; }
        #toast {
          position: fixed; bottom: 20px; right: 20px; background: #1e293b; border: 1px solid var(--accent);
          padding: 12px 18px; border-radius: 8px; display: none; max-width: 420px; box-shadow: 0 10px 25px rgba(0,0,0,0.4);
        }
      </style>
    </head>
    <body>
      <div class="container">
        <header>
          <div>
            <h1>NetScanner — Control de Red Local</h1>
            <div class="meta" id="summaryText">Iniciando escaneo de red...</div>
          </div>
          <div class="controls">
            <button id="scanBtn" onclick="runScan()">Escanear ahora</button>
          </div>
        </header>

        <div class="config-bar">
          <label>
            Método de expulsión
            <select id="kickMode" onchange="toggleRouterFields()">
              <option value="router-ssh">Router vía SSH (ACL / Hostapd)</option>
              <option value="arp-spoof">Corte ARP Local (Linux dsniff)</option>
            </select>
          </label>
          <label id="lblHost">
            IP Router (vacío = Gateway)
            <input type="text" id="routerHost" placeholder="192.168.1.1" size="14" />
          </label>
          <label id="lblUser">
            Usuario SSH
            <input type="text" id="routerUser" value="root" size="10" />
          </label>
          <label id="lblCmd" style="flex:1; min-width: 240px;">
            Comando bloqueo ({MAC} / {IP})
            <input type="text" id="routerCmd" value="hostapd_cli disassociate {MAC} && hostapd_cli deny_acl ADD_MAC {MAC}" style="width:100%" />
          </label>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>IP</th>
                <th>MAC</th>
                <th>Dispositivo / Hostname</th>
                <th>Estado</th>
                <th>RTT</th>
                <th>Puertos abiertos</th>
                <th>Acción</th>
              </tr>
            </thead>
            <tbody id="hostsBody">
              <tr><td colspan="7" style="text-align:center; padding:30px; color:#94a3b8;">Escaneando dispositivos en la red...</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div id="toast"></div>

      <script>
        let blockedIps = new Set();

        function toggleRouterFields() {
          const isSsh = document.getElementById('kickMode').value === 'router-ssh';
          ['lblHost', 'lblUser', 'lblCmd'].forEach(id => {
            document.getElementById(id).style.display = isSsh ? 'flex' : 'none';
          });
        }

        function showToast(msg) {
          const t = document.getElementById('toast');
          t.textContent = msg;
          t.style.display = 'block';
          setTimeout(() => { t.style.display = 'none'; }, 5000);
        }

        async function runScan() {
          const btn = document.getElementById('scanBtn');
          btn.disabled = true;
          btn.textContent = 'Escaneando...';

          try {
            const res = await fetch('/api/scan');
            const data = await res.json();
            blockedIps = new Set((data.activeBlocks || []).map(b => b.ip));
            renderHosts(data.summary);
          } catch (e) {
            showToast('Error al escanear: ' + e.message);
          } finally {
            btn.disabled = false;
            btn.textContent = 'Escanear ahora';
          }
        }

        function renderHosts(summary) {
          document.getElementById('summaryText').textContent =
            `Gateway: ${summary.gatewayIp || 'N/A'} | ${summary.aliveHostsCount} dispositivos activos de ${summary.totalHostsScanned} IPs | ${summary.totalOpenPortsFound} puertos abiertos`;

          const tbody = document.getElementById('hostsBody');
          if (!summary.hosts || summary.hosts.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding:24px;">No se encontraron dispositivos.</td></tr>';
            return;
          }

          tbody.innerHTML = summary.hosts.map(h => {
            const isBlocked = blockedIps.has(h.address);
            const name = h.hostName ? `${h.hostName} (${h.deviceType})` : h.deviceType;
            const ports = h.openPorts.length === 0
              ? '<span style="color:#64748b">Ninguno</span>'
              : h.openPorts.map(p => `${p.port}/${p.serviceName}`).join(', ');

            let actionBtn = '';
            if (h.isLocal || h.isGateway) {
              actionBtn = '<span style="color:#64748b; font-size:0.8rem;">Protegido</span>';
            } else if (isBlocked) {
              actionBtn = `<button class="restore" onclick="unkickHost('${h.address}')">Restaurar</button>`;
            } else {
              actionBtn = `<button class="danger" onclick="kickHost('${h.address}', '${h.macAddress}')">Expulsar</button>`;
            }

            return `
              <tr>
                <td><strong>${h.address}</strong></td>
                <td style="font-family:monospace">${h.macAddress}</td>
                <td>${name}</td>
                <td>${isBlocked ? '<span class="badge blocked">Expulsado</span>' : `<span class="badge">${h.state}</span>`}</td>
                <td>${h.roundtripTimeMs >= 0 ? h.roundtripTimeMs + ' ms' : '-'}</td>
                <td class="ports">${ports}</td>
                <td>${actionBtn}</td>
              </tr>
            `;
          }).join('');
        }

        async function kickHost(ip, mac) {
          const payload = {
            ip,
            mac,
            mode: document.getElementById('kickMode').value,
            routerHost: document.getElementById('routerHost').value,
            routerUser: document.getElementById('routerUser').value,
            routerCommandTemplate: document.getElementById('routerCmd').value
          };

          const res = await fetch('/api/kick', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          });
          const data = await res.json();
          showToast(data.message);
          if (data.success) {
            blockedIps.add(ip);
            runScan();
          }
        }

        async function unkickHost(ip) {
          const res = await fetch('/api/unkick', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip })
          });
          const data = await res.json();
          showToast(data.message);
          blockedIps.delete(ip);
          runScan();
        }

        runScan();
      </script>
    </body>
    </html>
    """;
}

static class DeviceIdentifier
{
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
        if (isLocal) return Environment.MachineName;

        var dnsName = await QueryReverseDnsAsync(ip, 300, ct);
        if (!string.IsNullOrWhiteSpace(dnsName)) return dnsName;

        return await QueryNetBiosNameAsync(ip, 250, ct);
    }

    public static string IdentifyDeviceLabel(string? mac, string? hostName, IReadOnlyList<OpenPortInfo> openPorts, bool isGateway, bool isLocal)
    {
        if (isLocal) return "PC Local";
        if (isGateway) return "Router / Gateway";

        var portSet = openPorts.Select(p => p.Port).ToHashSet();

        if (portSet.Contains(62078)) return "iPhone / iPad";
        if (portSet.Contains(8008) || portSet.Contains(8009)) return "Chromecast / Google TV";
        if (portSet.Contains(9100) || portSet.Contains(631)) return "Impresora de red";
        if (portSet.Contains(5000) && (portSet.Contains(445) || portSet.Contains(548))) return "Servidor NAS";
        if (portSet.Contains(3389)) return "PC Windows";
        if (portSet.Contains(548)) return "Mac";

        if (!string.IsNullOrWhiteSpace(mac) && mac.Length >= 8)
        {
            var oui = mac[..8];
            if (OuiVendors.TryGetValue(oui, out var vendor)) return vendor;

            var secondChar = char.ToUpperInvariant(mac[1]);
            if (secondChar is '2' or '6' or 'A' or 'E') return "Móvil / MAC Privada";
        }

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
                return entry.HostName;
        }
        catch { }

        return null;
    }

    private static async Task<string?> QueryNetBiosNameAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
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

                    if (suffix == 0x00 && !isGroup && !string.IsNullOrWhiteSpace(name))
                        return name;

                    offset += 18;
                }
            }
        }
        catch { }

        return null;
    }
}

static class NetworkParser
{
    public static IReadOnlyList<int> DefaultCommonPorts { get; } =
        [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 548, 587, 631, 993, 995, 1433, 3306, 3389, 5000, 5432, 5900, 6379, 8008, 8009, 8080, 8443, 9100, 27017, 62078];

    public static (string Cidr, string Gateway, string InterfaceName, LocalHostInfo LocalHost)? DetectRouterNetwork()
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

                return ($"{FromUInt32(netVal)}/{prefix}", gateway.ToString(), iface.Name, new LocalHostInfo(ua.Address, macStr));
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