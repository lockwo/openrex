// How the workspace opens a link another client sends with client.url.open,
// such as rex open. As in Rex's apps, web, mail and file links open
// directly, a link to localhost names the server's computer, a file link
// names a file there, and any other scheme launches another app.

// Schemes a page must never open: they run script or read local data.
const unsafe = new Set(["javascript:", "data:", "blob:", "vbscript:", "about:", "filesystem:"]);

// isLoopbackHost says whether a URL host names the computer it is used on:
// localhost and its subdomains, loopback addresses, and the any address.
export function isLoopbackHost(host) {
  let h = String(host).trim().toLowerCase().replace(/\.$/, "");
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  if (h === "localhost" || h.endsWith(".localhost") || h === "::1" || h === "::" || h === "0.0.0.0") return true;
  // An IPv4-mapped IPv6 address, which URL writes in hex: ::ffff:7f00:1.
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (mapped) return (parseInt(mapped[1], 16) >> 8) === 127 || (mapped[1] === "0" && mapped[2] === "0");
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

const shown = text => String(text).replace(/[\u0000-\u001f\u007f]/g, "");

// classifyLink reads what client.url.open asks for: {kind:"invalid",
// message}, {kind:"unsafe"}, {kind:"file", path}, {kind:"local", url},
// {kind:"web", url} or {kind:"app", url, scheme}.
export function classifyLink(text) {
  const raw = String(text ?? "");
  let u;
  try { u = /^[a-z][a-z0-9+.-]*:/i.test(raw) ? new URL(raw) : null; } catch { u = null; }
  if (!u) return {kind:"invalid", message:`${shown(raw)} isn't a URL OpenRex can open. Include the scheme, as in https://example.com.`};
  if (unsafe.has(u.protocol)) return {kind:"unsafe"};
  if (u.protocol === "file:") {
    let path = "";
    try { path = decodeURIComponent(u.pathname); } catch { /* A malformed escape is a hidden character. */ }
    if (!path || path === "/" || /[\u0000-\u001f\u007f]/.test(path))
      return {kind:"invalid", message:"The file link's path is empty or has hidden characters."};
    if (u.host && u.hostname !== "localhost" || !raw.toLowerCase().startsWith("file:///") && !raw.toLowerCase().startsWith("file://localhost/"))
      return {kind:"invalid", message:`${shown(raw)} isn't a file link OpenRex can open. Write the full path after three slashes, as in file:///home/me/report.pdf.`};
    return {kind:"file", path};
  }
  if ((u.protocol === "http:" || u.protocol === "https:") && isLoopbackHost(u.hostname)) return {kind:"local", url:u.href};
  if (u.protocol === "http:" || u.protocol === "https:" || u.protocol === "mailto:") return {kind:"web", url:u.href};
  return {kind:"app", url:raw, scheme:u.protocol.slice(0, -1)};
}

// Files a browser can show without running anything, by extension, with the
// type to show them as. Anything else is saved instead. OpenRex's Mac and
// Windows apps open the same types directly (Windows leaves out csv, which
// Excel opens) and only show any other in Finder or File Explorer.
const viewable = {
  txt:"text/plain", log:"text/plain", md:"text/plain", csv:"text/plain", json:"text/plain", yaml:"text/plain", yml:"text/plain",
  pdf:"application/pdf", png:"image/png", jpg:"image/jpeg", jpeg:"image/jpeg", gif:"image/gif", webp:"image/webp",
  mp3:"audio/mpeg", wav:"audio/wav", mp4:"video/mp4", webm:"video/webm",
};

// viewType is the type to show a downloaded file as in a new page, or ""
// to save it.
export function viewType(name) {
  const ext = /\.([a-z0-9]+)$/i.exec(String(name))?.[1]?.toLowerCase();
  return (ext && viewable[ext]) || "";
}
