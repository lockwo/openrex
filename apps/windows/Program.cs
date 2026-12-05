using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new Launcher());
    }
}

internal sealed class Launcher : Form
{
    private sealed record Bookmark(string Origin, string Name);
    private sealed record Session(string id, string label, int live, int exited, int working, int blocked)
    {
        public bool Valid => id is { Length: > 0 and <= 128 } && label is { Length: <= 128 } &&
            live is >= 0 and <= 1_000_000 && exited is >= 0 and <= 1_000_000 &&
            working >= 0 && blocked >= 0 && (long)working + blocked <= live;
        public string Activity => $"{live} live" + (working > 0 ? $", {working} working" : "") +
            (blocked > 0 ? $", {blocked} blocked" : "") + (exited > 0 ? $", {exited} exited" : "");
    }
    private sealed record Summary(string kind, Session[]? sessions, int total, string? selected)
    {
        public bool Valid => kind == "openrex.workspace.v1" && total >= 0 &&
            (sessions == null ? total == 0 && selected == null :
                sessions.Length == Math.Min(512, total) && sessions.All(s => s?.Valid == true) &&
                sessions.Select(s => s.id).Distinct().Count() == sessions.Length &&
                (selected == null || sessions.Any(s => s.id == selected)));
    }
    private sealed class Host(Uri origin, string name)
    {
        public Uri Origin { get; } = origin;
        public string Name { get; set; } = name;
        public TreeNode Node { get; } = new();
        public Dictionary<string, TreeNode> Rows { get; } = new(StringComparer.Ordinal);
        public WebView2? View;
        public bool Committed;
        public Summary? Report;
        public string Status = "Disconnected";
        public bool Allows(string candidate) =>
            Uri.TryCreate(candidate, UriKind.Absolute, out var u) && u.UserInfo.Length == 0 &&
            Origin.Scheme == u.Scheme && Origin.Port == u.Port &&
            Origin.IdnHost.Equals(u.IdnHost, StringComparison.OrdinalIgnoreCase);
    }
    private sealed record Target(Host Host, string SessionId);
    private sealed record PairAnswer(string? state, string? code, string? server, string? error);
    private readonly Dictionary<string, Host> hosts = new();
    private readonly TextBox address = new() { Text = "http://127.0.0.1:7731", Dock = DockStyle.Fill, PlaceholderText = "Server URL", AccessibleName = "Server URL" };
    private readonly TextBox pairLink = new() { Dock = DockStyle.Fill, PlaceholderText = "Pairing link (optional)", AccessibleName = "Pairing link" };
    private readonly TextBox alias = new() { Dock = DockStyle.Fill, PlaceholderText = "Host name (optional)", AccessibleName = "Host name", MaxLength = 128 };
    private readonly Button connect = new() { Text = "Connect", AutoSize = true };
    private readonly Button cancelPairing = new() { Text = "Cancel pairing", AutoSize = true, Enabled = false };
    private readonly Button disconnect = new() { Text = "Disconnect", AutoSize = true, Enabled = false };
    private readonly Button remove = new() { Text = "Remove", AutoSize = true, Enabled = false };
    private readonly TreeView tree = new() { Dock = DockStyle.Fill, HideSelection = false, ShowNodeToolTips = true, AccessibleName = "Hosts and sessions" };
    private readonly Panel content = new() { Dock = DockStyle.Fill };
    private readonly Label status = new() { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6), UseMnemonic = false };
    private static readonly string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OpenRex");
    private static readonly string bookmarks = Path.Combine(folder, "hosts.json");
    private static readonly string deviceKeys = Path.Combine(folder, "device-keys.json");
    // Pairing sends this device's key only to the address it asked.
    private static readonly HttpClient http = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }) { Timeout = Timeout.InfiniteTimeSpan };
    private CancellationTokenSource? pairing;
    private Host? active;

    internal Launcher()
    {
        Text = "OpenRex";
        ClientSize = new Size(1080, 700);
        MinimumSize = new Size(700, 400);
        var bar = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 7, AutoSize = true, Padding = new Padding(6) };
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 35));
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
        foreach (var control in new Control[] { address, pairLink, alias, connect, cancelPairing, disconnect, remove }) bar.Controls.Add(control);
        var split = new SplitContainer { Dock = DockStyle.Fill, Width = ClientSize.Width, SplitterDistance = 300 };
        split.Panel1.Controls.Add(tree);
        split.Panel2.Controls.Add(content);
        Controls.Add(split);
        Controls.Add(status);
        Controls.Add(bar);
        AcceptButton = connect;
        status.Text = "For a local server, opt in with openrex server start --http-listen 127.0.0.1:7731. To pair instead of using an access token, paste a pairing link from a server running with --browser-pairing.";
        address.TextChanged += (_, _) => {
            if (active != null && alias.Text == active.Name &&
                (!ValidServer(address.Text, out var uri) || uri != active.Origin)) alias.Clear();
        };
        tree.AfterSelect += (_, e) => { if (e.Node != null && e.Action == TreeViewAction.ByKeyboard) Choose(e.Node); };
        tree.NodeMouseClick += (_, e) => { if (e.Button == MouseButtons.Left) Choose(e.Node); };
        tree.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter && tree.SelectedNode != null) { Choose(tree.SelectedNode); e.SuppressKeyPress = true; } };
        pairLink.TextChanged += (_, _) => connect.Text = pairLink.Text.Trim().Length == 0 ? "Connect" : "Pair";
        connect.Click += async (_, _) => await ConnectAsync();
        cancelPairing.Click += (_, _) => {
            var running = pairing;
            pairing = null;
            running?.Cancel();
            connect.Enabled = true;
            cancelPairing.Enabled = false;
            status.Text = "Pairing cancelled.";
        };
        disconnect.Click += (_, _) => { if (active != null) CloseHost(active); };
        remove.Click += (_, _) => {
            if (active == null) return;
            var old = active;
            active = null;
            CloseHost(old);
            ForgetDeviceKey(old.Origin);
            hosts.Remove(old.Origin.AbsoluteUri);
            tree.Nodes.Remove(old.Node);
            address.Text = "http://127.0.0.1:7731";
            alias.Clear();
            if (tree.SelectedNode != null) Choose(tree.SelectedNode);
            else { remove.Enabled = disconnect.Enabled = false; status.Text = "No host selected."; }
            Save();
        };
        FormClosed += (_, _) => { pairing?.Cancel(); foreach (var host in hosts.Values) ReleaseView(host); };
        try
        {
            if (File.Exists(bookmarks))
                foreach (var saved in JsonSerializer.Deserialize<Bookmark[]>(File.ReadAllText(bookmarks)) ?? [])
                    if (saved != null && ValidServer(saved.Origin, out var uri) && !hosts.ContainsKey(uri.AbsoluteUri))
                        Add(uri, saved.Name);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        { status.Text = "Could not read saved hosts."; }
    }

    private Host Add(Uri origin, string? name)
    {
        var host = new Host(origin, string.IsNullOrWhiteSpace(name) ? origin.Authority : name[..Math.Min(name.Length, 128)]);
        host.Node.Tag = host;
        hosts.Add(origin.AbsoluteUri, host);
        tree.Nodes.Add(host.Node);
        RefreshHost(host);
        return host;
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(folder);
            string temp = bookmarks + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(hosts.Values.Select(h => new Bookmark(h.Origin.AbsoluteUri, h.Name))));
            File.Move(temp, bookmarks, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { status.Text = "Could not save the host list."; }
    }

    private static bool ValidServer(string text, out Uri origin)
    {
        origin = null!;
        if (string.IsNullOrWhiteSpace(text) || text.Contains('\\') || !Uri.TryCreate(text.Trim(), UriKind.Absolute, out var u) ||
            u.Host.Length == 0 || u.UserInfo.Length != 0 || u.AbsolutePath != "/" ||
            u.Query.Length != 0 || u.Fragment.Length != 0 || u.Port == 0) return false;
        if (u.Scheme != "https" && !(u.Scheme == "http" &&
            (u.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
             u.IdnHost is "127.0.0.1" or "::1" or "[::1]"))) return false;
        origin = new Uri(u.GetLeftPart(UriPartial.Authority));
        return true;
    }

    private void ShowHost(Host host)
    {
        if (active != host && active?.View != null) active.View.Visible = false;
        active = host;
        address.Text = host.Origin.GetLeftPart(UriPartial.Authority);
        alias.Text = host.Name;
        if (host.View != null) { host.View.Visible = true; host.View.BringToFront(); }
        UpdateStatus(host);
    }

    private void Choose(TreeNode node)
    {
        if (node.Tag is Host h) { ShowHost(h); return; }
        if (node.Tag is not Target target) return;
        var host = target.Host;
        ShowHost(host);
        if (host.Committed && host.View?.CoreWebView2 is {} core && host.Allows(core.Source) &&
            host.Report?.sessions?.Any(s => s.id == target.SessionId) == true)
            core.PostWebMessageAsJson(JsonSerializer.Serialize(new { kind = "openrex.select.v1", id = target.SessionId }));
    }

    private void UpdateStatus(Host host)
    {
        if (active != host) return;
        status.Text = $"{host.Origin.GetLeftPart(UriPartial.Authority)}   {host.Status}";
        remove.Enabled = true;
        disconnect.Enabled = host.View != null;
    }

    private void RefreshHost(Host host)
    {
        var report = host.Report;
        string state = report?.sessions == null ? host.Status : $"{report.total} {(report.total == 1 ? "session" : "sessions")}" + (report.total > 512 ? " (first 512 shown)" : "");
        string address = host.Origin.GetLeftPart(UriPartial.Authority);
        string title = $"{host.Name}   ({state})";
        if (host.Node.Text != title) host.Node.Text = title;
        host.Node.ToolTipText = $"{address}\n{state}";
        // Keep existing nodes, expansion and keyboard selection as activity changes.
        var nodes = host.Node.Nodes;
        var rows = report?.sessions ?? [];
        var remaining = rows.Select(s => s.id).ToHashSet();
        tree.BeginUpdate();
        try
        {
            for (int i = nodes.Count - 1; i >= 0; i--)
                if (!remaining.Contains(nodes[i].Name)) { host.Rows.Remove(nodes[i].Name); nodes.RemoveAt(i); }
            bool first = nodes.Count == 0;
            foreach (var row in rows)
            {
                if (!host.Rows.TryGetValue(row.id, out var node))
                {
                    node = nodes.Add(row.id, "");
                    node.Tag = new Target(host, row.id);
                    host.Rows.Add(row.id, node);
                }
                string caption = $"{row.label}   {row.Activity}" + (row.id == report?.selected ? " (selected)" : "");
                if (node.Text != caption) node.Text = caption;
                node.ToolTipText = caption;
            }
            if (first && rows.Length > 0) host.Node.Expand();
        }
        finally { tree.EndUpdate(); }
        UpdateStatus(host);
    }

    private static void ReleaseView(Host host)
    {
        var old = host.View;
        host.View = null;
        host.Committed = false;
        if (old == null) return;
        try { old.CoreWebView2?.Profile.Delete(); }
        // A crashed browser or an older runtime may not support profile cleanup.
        // The view was InPrivate and its random profile is never opened again.
        catch (Exception ex) when (ex is InvalidOperationException or NotImplementedException or COMException) { }
        finally { old.Dispose(); }
    }

    private void CloseHost(Host host)
    {
        ReleaseView(host);
        Reset(host, "Disconnected");
    }

    private void Reset(Host host, string state)
    {
        host.Report = null;
        host.Status = state;
        RefreshHost(host);
    }

    // A rex://pair link in Rex's form: a= is the server's tunnel address
    // ("rx..."), n= what the server calls itself, t= the window's one-time
    // token. It names no web address, so the person also gives the server's URL.
    private static bool PairingLink(string text, out string name, out string token)
    {
        name = token = "";
        if (!Uri.TryCreate(text.Trim(), UriKind.Absolute, out var u) || u.Scheme != "rex" ||
            !u.Host.Equals("pair", StringComparison.OrdinalIgnoreCase)) return false;
        var query = u.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Split('=', 2)).Where(p => p.Length == 2)
            .GroupBy(p => p[0]).ToDictionary(g => g.Key, g => Uri.UnescapeDataString(g.First()[1].Replace('+', ' ')));
        if (!query.TryGetValue("a", out var a) || !a.StartsWith("rx", StringComparison.Ordinal) ||
            !query.TryGetValue("t", out var t) || t.Length is 0 or > 256) return false;
        token = t;
        name = new string((query.GetValueOrDefault("n") ?? "").Where(c => !char.IsControl(c)).Take(64).ToArray());
        return true;
    }

    // The key a paired device presents as its credential, one per server,
    // kept encrypted for this Windows account with DPAPI.
    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public int Size; public IntPtr Data; }
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(ref Blob input, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static byte[]? Dpapi(byte[] data, bool protect)
    {
        var input = new Blob { Size = data.Length, Data = Marshal.AllocHGlobal(Math.Max(1, data.Length)) };
        try
        {
            Marshal.Copy(data, 0, input.Data, data.Length);
            const int noUI = 1;
            bool ok = protect ? CryptProtectData(ref input, "OpenRex device key", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, noUI, out var output)
                              : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, noUI, out output);
            if (!ok) return null;
            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, output.Size);
            LocalFree(output.Data);
            return result;
        }
        finally { Marshal.FreeHGlobal(input.Data); }
    }

    private static Dictionary<string, string> ReadDeviceKeys()
    {
        try { return File.Exists(deviceKeys) ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(deviceKeys)) ?? new() : new(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return new(); }
    }

    private static string? DeviceKey(Uri origin)
    {
        if (!ReadDeviceKeys().TryGetValue(origin.AbsoluteUri, out var sealedKey)) return null;
        try { return Dpapi(Convert.FromBase64String(sealedKey), false) is { } key ? Encoding.UTF8.GetString(key) : null; }
        catch (FormatException) { return null; }
    }

    private static bool SaveDeviceKeys(Dictionary<string, string> keys)
    {
        try
        {
            Directory.CreateDirectory(folder);
            string temp = deviceKeys + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(keys));
            File.Move(temp, deviceKeys, true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static bool KeepDeviceKey(Uri origin, string key)
    {
        if (Dpapi(Encoding.UTF8.GetBytes(key), true) is not { } sealedKey) return false;
        var keys = ReadDeviceKeys();
        keys[origin.AbsoluteUri] = Convert.ToBase64String(sealedKey);
        return SaveDeviceKeys(keys);
    }

    private static void ForgetDeviceKey(Uri origin)
    {
        var keys = ReadDeviceKeys();
        if (keys.Remove(origin.AbsoluteUri)) SaveDeviceKeys(keys);
    }

    // The server's reason, as a sentence.
    private static string? Sentence(string? reason) =>
        string.IsNullOrEmpty(reason) ? null : char.ToUpperInvariant(reason[0]) + reason[1..] + (reason.EndsWith('.') ? "" : ".");

    // Pair as the web client does with a server started with --browser-pairing
    // (OpenRex only): ask its web address with a key of this device's own as
    // the bearer credential and the link's token, show the code it streams
    // back while the owner decides, and connect with the key once allowed.
    private async Task PairAsync(Uri origin, string name, string token)
    {
        pairing?.Cancel();
        var cancel = pairing = new CancellationTokenSource(TimeSpan.FromMinutes(6));
        string key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string shown = name.Length == 0 ? origin.Authority : name;
        connect.Enabled = false;
        cancelPairing.Enabled = true;
        status.Text = $"Asking {shown} to pair…";
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/api/pair"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
            string device = Environment.MachineName;
            request.Content = new StringContent(JsonSerializer.Serialize(new { token, name = device[..Math.Min(device.Length, 64)] }), Encoding.UTF8, "application/json");
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel.Token);
            int code = (int)response.StatusCode;
            // A server without --browser-pairing, or a Rex server, asks for
            // its credential instead.
            if (code is 401 or 404)
            {
                status.Text = "This server doesn't let devices pair at its web address. Start it with --browser-pairing, or connect with its access token.";
                return;
            }
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cancel.Token));
            while (await reader.ReadLineAsync(cancel.Token) is { } line)
            {
                PairAnswer? answer;
                try { answer = JsonSerializer.Deserialize<PairAnswer>(line); }
                catch (JsonException) { continue; }
                if (answer == null) continue;
                if (code == 200 && answer.state == "waiting")
                {
                    if (answer.code is { } shownCode)
                        status.Text = $"Check that {answer.server ?? shown} shows {(shownCode.Length == 6 ? shownCode[..3] + " " + shownCode[3..] : shownCode)}, then allow this device there.";
                    continue;
                }
                if (code != 200 || answer.state != "paired")
                {
                    status.Text = Sentence(answer.error) ?? (code == 200 ? "The server did not pair this device." : $"The server returned HTTP {code}.");
                    return;
                }
                if (!KeepDeviceKey(origin, key)) { status.Text = "Paired, but this device's key could not be saved."; return; }
                string title = alias.Text.Trim() is { Length: > 0 } given ? given : answer.server is { Length: > 0 } server ? server : name;
                var host = hosts.TryGetValue(origin.AbsoluteUri, out var known) ? known : Add(origin, title);
                CloseHost(host);
                pairLink.Clear();
                address.Text = origin.GetLeftPart(UriPartial.Authority);
                alias.Text = title.Length == 0 ? host.Name : title[..Math.Min(title.Length, 128)];
                await ConnectAsync();
                return;
            }
            status.Text = code == 200 ? "The server stopped answering before its owner did." : $"The server returned HTTP {code}.";
        }
        // Cancelled by the person, or replaced by a newer request to pair.
        catch (OperationCanceledException) when (pairing != cancel) { }
        catch (OperationCanceledException) { status.Text = "The server's owner did not answer in time."; }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        { status.Text = $"Pairing failed: {ex.Message}"; }
        finally
        {
            if (pairing == cancel) { pairing = null; connect.Enabled = true; cancelPairing.Enabled = false; }
            cancel.Dispose();
        }
    }

    private async Task ConnectAsync()
    {
        if (PairingLink(address.Text, out _, out _))
        {
            pairLink.Text = address.Text.Trim();
            address.Text = active?.Origin.GetLeftPart(UriPartial.Authority) ?? "http://127.0.0.1:7731";
            status.Text = "A pairing link doesn't name the server's web address. Check the server URL, then choose Pair.";
            return;
        }
        if (!ValidServer(address.Text, out var origin))
        {
            status.Text = "Use an HTTPS server origin or loopback HTTP, without credentials, a path, or a query.";
            return;
        }
        if (pairLink.Text.Trim().Length != 0)
        {
            if (PairingLink(pairLink.Text, out var serverName, out var token)) await PairAsync(origin, serverName, token);
            else status.Text = "This is not a pairing link. Copy the rex://pair link the server shows.";
            return;
        }
        var name = alias.Text.Trim();
        if (!hosts.TryGetValue(origin.AbsoluteUri, out var host)) host = Add(origin, name);
        else if (name.Length != 0) host.Name = name;
        tree.SelectedNode = host.Node;
        ShowHost(host);
        Save();
        if (host.View != null) { RefreshHost(host); return; }
        // Give each view its own InPrivate profile, including a reconnect or a
        // second copy of the launcher. Cookies do not otherwise isolate ports.
        var view = new WebView2 {
            Dock = DockStyle.Fill,
            AllowExternalDrop = false,
            CreationProperties = new CoreWebView2CreationProperties {
                IsInPrivateModeEnabled = true, ProfileName = Guid.NewGuid().ToString("N"),
                UserDataFolder = Path.Combine(folder, "WebView2")
            }
        };
        host.View = view;
        content.Controls.Add(view);
        view.BringToFront();
        Reset(host, "Connecting");
        bool Current() => !IsDisposed && !view.IsDisposed && host.View == view;
        try
        {
            await view.EnsureCoreWebView2Async();
            if (!Current()) return;
            var core = view.CoreWebView2;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.IsWebMessageEnabled = true;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.IsPasswordAutosaveEnabled = false;
            core.Settings.IsGeneralAutofillEnabled = false;
            core.NavigationStarting += (_, e) => {
                e.Cancel = !host.Allows(e.Uri);
                if (!e.Cancel && Current()) { host.Committed = false; Reset(host, "Connecting"); }
            };
            core.ContentLoading += (_, e) => {
                if (!Current()) return;
                host.Committed = !e.IsErrorPage && host.Allows(core.Source);
                Reset(host, host.Committed ? "Awaiting sign-in" : "Load failed");
            };
            core.FrameNavigationStarting += (_, e) => e.Cancel = !host.Allows(e.Uri);
            core.NewWindowRequested += (_, e) => e.Handled = true;
            core.LaunchingExternalUriScheme += (_, e) => e.Cancel = true;
            core.DownloadStarting += (_, e) => e.Cancel = true;
            core.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
            core.NavigationCompleted += (_, e) => {
                if (Current() && !e.IsSuccess && e.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled) {
                    host.Committed = false;
                    // The server opens no HTTP listener unless one is configured.
                    Reset(host, e.WebErrorStatus == CoreWebView2WebErrorStatus.CannotConnect && origin.IsLoopback && origin.Scheme == "http"
                        ? $"Nothing answers at {origin.Authority}. Start OpenRex with --http-listen {origin.Host}:{origin.Port}."
                        : $"Load failed: {e.WebErrorStatus}");
                }
            };
            core.ProcessFailed += (_, e) => {
                if (Current() && e.ProcessFailedKind is CoreWebView2ProcessFailedKind.BrowserProcessExited or CoreWebView2ProcessFailedKind.RenderProcessExited) {
                    host.Committed = false; Reset(host, "WebView2 stopped. Disconnect and reconnect.");
                }
            };
            // This event is for the top-level document only. Never subscribe to
            // CoreWebView2Frame.WebMessageReceived or expose host objects.
            core.WebMessageReceived += async (_, e) => {
                if (!Current() || !host.Committed || !host.Allows(e.Source) || !host.Allows(core.Source)) return;
                try
                {
                    string text = e.TryGetWebMessageAsString();
                    if (text.Length > 160 << 20) return;
                    if (JsonSerializer.Deserialize<OpenRequest>(text) is { kind: "openrex.open.v1", id: { Length: > 0 and <= 32 } } open)
                    {
                        string? problem = await OpenAsync(open);
                        if (Current() && host.Allows(core.Source))
                            core.PostWebMessageAsJson(JsonSerializer.Serialize(new { kind = "openrex.opened.v1", id = open.id, ok = problem == null, message = problem ?? "" }));
                        return;
                    }
                    if (text.Length > 512 * 1024) return;
                    var message = JsonSerializer.Deserialize<Summary>(text);
                    if (message?.Valid != true) return;
                    host.Report = message;
                    host.Status = message.sessions == null ? "Not authenticated or offline" : "Connected";
                    RefreshHost(host);
                }
                catch (Exception ex) when (ex is JsonException or ArgumentException) { }
            };
            // The page reads a paired device's key from the fragment, which
            // never reaches the network, and forgets it from its history.
            var key = DeviceKey(origin);
            core.Navigate(key == null ? origin.AbsoluteUri : origin.AbsoluteUri + "#token=" + key);
        }
        catch (Exception ex)
        {
            if (!Current()) return;
            CloseHost(host);
            Reset(host, $"Could not open WebView2: {ex.Message}");
        }
    }

    // What the workspace asks this app to open for client.url.open: a link,
    // or a file it downloaded from the server's computer.
    private sealed record OpenRequest(string? kind, string? id, string? url, string? file, string? data);
    private static readonly string trustedLinks = Path.Combine(folder, "trusted-links.json");

    // Opens links and files as Rex's app does: web and mail links directly,
    // and a link that launches another app after asking unless Always Open
    // trusted its scheme. A file from the server's computer opens directly
    // only when its type can just be viewed; any other is shown in File
    // Explorer once the person agrees, and never run. Returns why it did not
    // open.
    private async Task<string?> OpenAsync(OpenRequest request)
    {
        if (request.url is { } link)
        {
            if (!Uri.TryCreate(link, UriKind.Absolute, out var url)) return $"{link} isn't a URL OpenRex can open.";
            string scheme = url.Scheme.ToLowerInvariant();
            // The workspace downloads a file link's file and hands over the
            // copy: a file link here would name a program on this PC or a
            // share.
            if (scheme == "file") return "OpenRex refused the request.";
            if (scheme is not ("http" or "https" or "mailto"))
            {
                var trusted = ReadTrusted();
                if (!trusted.Contains(scheme))
                {
                    var choice = MessageBox.Show(this, $"{link}\n\nLinks that open other apps need confirmation. Choose Yes to open it, or No to always open {scheme}: links.",
                        $"Open this {scheme} link?", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question, MessageBoxDefaultButton.Button3);
                    if (choice == DialogResult.Cancel) return "the link was not opened";
                    if (choice == DialogResult.No) { trusted.Add(scheme); SaveTrusted(trusted); }
                }
            }
            return Shell(url.AbsoluteUri) ? null : "The system couldn't open the link.";
        }
        if (request.file is not { } name || request.data is not { } encoded) return "OpenRex refused the request.";
        byte[] bytes;
        try { bytes = Convert.FromBase64String(encoded); }
        catch (FormatException) { return "OpenRex refused the request."; }
        // Windows drops trailing dots and spaces from a name, which would
        // change the type it is opened as.
        string safe = new string(Path.GetFileName(name).Where(c => !char.IsControl(c) && Array.IndexOf(Path.GetInvalidFileNameChars(), c) < 0).ToArray()).TrimEnd('.', ' ');
        if (safe.Length == 0 || safe.StartsWith('.')) safe = "download" + safe;
        string copy = Path.Combine(Path.GetTempPath(), "OpenRex Downloads", Guid.NewGuid().ToString("N"), safe);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
            await File.WriteAllBytesAsync(copy, bytes);
            // Mark of the Web: the copy came from another computer, so
            // SmartScreen and Office's Protected View treat it as they treat
            // a download from the internet.
            await File.WriteAllTextAsync(copy + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return $"Couldn't save a copy of {safe}: {ex.Message}"; }
        if (ViewOnly(safe)) return Shell(copy) ? null : $"The system couldn't open {safe}.";
        if (MessageBox.Show(this, $"“{safe}” came from the server's computer. OpenRex doesn't open files of this type, because opening one could run code on this PC.\n\nShow the copy in File Explorer?",
                $"Show “{safe}”?", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return "the file was not opened";
        return Reveal(copy) ? null : $"The system couldn't show {safe}.";
    }

    // Types that open in a viewer and run nothing, as the web client's
    // viewType lists them. A CSV file is left out: its usual app here,
    // Excel, can run what a cell holds.
    private static bool ViewOnly(string name) => Path.GetExtension(name).ToLowerInvariant() is
        ".txt" or ".log" or ".md" or ".json" or ".yaml" or ".yml" or ".pdf" or ".png" or ".jpg" or ".jpeg" or ".gif" or ".webp" or
        ".mp3" or ".wav" or ".mp4" or ".webm";

    // Reveal selects a file in a File Explorer window without opening it.
    private static bool Reveal(string path)
    {
        try
        {
            using var _ = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), $"/select,\"{path}\"") { UseShellExecute = false });
            return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or FileNotFoundException) { return false; }
    }

    private static bool Shell(string target)
    {
        try { using var _ = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(target) { UseShellExecute = true }); return true; }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or FileNotFoundException) { return false; }
    }

    private static HashSet<string> ReadTrusted()
    {
        try { return File.Exists(trustedLinks) ? JsonSerializer.Deserialize<HashSet<string>>(File.ReadAllText(trustedLinks)) ?? new() : new(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return new(); }
    }

    private static void SaveTrusted(HashSet<string> schemes)
    {
        try
        {
            Directory.CreateDirectory(folder);
            File.WriteAllText(trustedLinks, JsonSerializer.Serialize(schemes));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
