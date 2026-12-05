// Device pairing. A browser can't dial the server's pairing tunnel, so with
// the server's --browser-pairing (OpenRex only) a browser given a
// rex://pair link on the server's own page asks this server to pair with a
// key it makes, shows the server's six-digit code, and once the owner
// allows it, uses the key as its credential. The owner side lists paired
// devices, opens a window and answers the device that asks.

// parsePairingLink reads a pairing link in Rex's form, whose a= is the
// server's tunnel address ("rx..."). It names no web address, so the link
// pairs with the server whose page it is pasted on. It throws an Error whose
// message can be shown.
export function parsePairingLink(text) {
  let link;
  try { link = new URL(text.trim()); } catch { /* reported below */ }
  const address = link?.searchParams.get("a"), token = link?.searchParams.get("t");
  if (link?.protocol !== "rex:" || link.host !== "pair" || !address?.startsWith("rx") || !token) throw new Error("This is not a pairing link.");
  return { token, name: link.searchParams.get("n") || "" };
}

export function newDeviceKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// lines yields each non-blank line of a streamed response body.
export async function* lines(body) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  for (;;) {
    const { value, done } = await reader.read();
    pending += decoder.decode(value, { stream: !done });
    const parts = pending.split("\n");
    pending = done ? "" : parts.pop();
    for (const line of parts) if (line.trim()) yield line;
    if (done) { if (pending.trim()) yield pending; return; }
  }
}

// askToPair resolves once the owner allows the device and throws an Error
// with the server's reason otherwise. onCode gets the code to show.
export async function askToPair({ token, key, name, onCode, signal }) {
  const response = await fetch("/api/pair", {
    method: "POST", mode: "same-origin", credentials: "omit", redirect: "error", cache: "no-store", signal,
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify({ token, name })
  });
  if (!response.ok) {
    const message = await response.json().catch(() => ({}));
    throw new Error(message.error ? `${message.error[0].toUpperCase()}${message.error.slice(1)}.` : `Server returned HTTP ${response.status}.`);
  }
  for await (const line of lines(response.body)) {
    const answer = JSON.parse(line);
    if (answer.state === "waiting") onCode(answer.code);
    else if (answer.state === "paired") return answer;
    else throw new Error(answer.error ? `${answer.error[0].toUpperCase()}${answer.error.slice(1)}.` : "The server did not pair this device.");
  }
  throw new Error("The server stopped answering before the owner did.");
}

export function deviceName() {
  const platform = navigator.userAgentData?.platform || navigator.platform || "";
  return platform ? `Browser on ${platform}`.slice(0, 64) : "Browser";
}

const when = stamp => new Date(stamp).toLocaleString();

// ownerPairing drives the pairing section of the connection settings. It
// shows only for a caller the server lets manage pairing.
export function ownerPairing({ section, status, call, notify }) {
  const $ = name => section.querySelector(`[data-pairing="${name}"]`);
  let link = "", timer = 0, shown = false;
  async function render() {
    clearTimeout(timer);
    if (!shown) return;
    let pairing;
    try { pairing = await status(); } catch { pairing = undefined; }
    if (!shown) return;
    section.hidden = !pairing;
    if (!pairing) return;
    const devices = pairing.devices ?? [];
    $("devices").replaceChildren(...devices.map(d => {
      const row = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = `${d.name || "Unnamed device"}${d.connected ? " (connected)" : ""}`;
      label.title = `${d.id}\nPaired ${d.paired_at ? when(d.paired_at) : ""}`;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "Remove";
      remove.onclick = () => act("server.pairing.remove", { device_id: d.id });
      row.append(label, remove);
      return row;
    }));
    $("none").hidden = devices.length > 0;
    const open = !!pairing.open_until;
    if (!open) link = "";
    $("window").hidden = !open;
    $("open").textContent = open ? "New link" : "Pair a device";
    $("close").hidden = $("copy").hidden = !open;
    $("link").value = link;
    $("until").textContent = open ? `A device can ask to pair until ${new Date(pairing.open_until).toLocaleTimeString()}.` : "";
    const request = pairing.request;
    $("request").textContent = request ? `${request.name || "A device"} asks to pair. Allow it only if it shows ${request.code.replace(/(\d{3})(\d{3})/, "$1 $2")}.` : open ? "Waiting for a device to ask…" : "";
    for (const name of ["confirm", "reject"]) {
      $(name).hidden = !request;
      $(name).dataset.device = request?.device_id ?? "";
    }
    if (open) timer = setTimeout(render, 1000);
  }
  async function act(method, payload) {
    try {
      const result = await call(method, payload);
      if (result?.link) link = result.link;
    } catch (err) {
      notify(err.message);
    }
    render();
  }
  $("open").onclick = () => act("server.pairing.open", {});
  $("close").onclick = () => act("server.pairing.close", {});
  $("confirm").onclick = () => act("server.pairing.confirm", { device_id: $("confirm").dataset.device });
  $("reject").onclick = () => act("server.pairing.reject", { device_id: $("reject").dataset.device });
  $("copy").onclick = () => navigator.clipboard?.writeText(link).then(() => notify("Pairing link copied."), () => $("link").select());
  return {
    show() { shown = true; render(); },
    hide() { shown = false; clearTimeout(timer); link = ""; section.hidden = true; }
  };
}
