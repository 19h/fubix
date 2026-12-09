const input = document.querySelector("#address");
input.value = localStorage.getItem("serviceOrigin") ?? "";
const stored = localStorage.getItem("witnessOperators");
for (const [i, witness] of JSON.parse(stored ?? "[]").entries()) {
  document.getElementById("origin" + i).value = witness.origin;
  document.getElementById("key" + i).value = witness.pubkey;
}
document.querySelector("#connect").addEventListener("submit", async event => {
  event.preventDefault();
  const status = document.querySelector("#message");
  try {
    const url = new URL(input.value.trim());
    if (url.protocol !== "https:" || url.username || url.password || url.search ||
        url.pathname !== "/" || (url.hash && !url.hash.startsWith("#v10/"))) {
      throw new Error("Enter an HTTPS service origin or a v10 capability link.");
    }
    const saved = localStorage.getItem("serviceOrigin");
    if (saved && url.origin !== saved) {
      throw new Error("Use a separate browser profile for a different service.");
    }
    const witnesses = [0, 1].map(i => {
      const endpoint = new URL(document.getElementById("origin" + i).value.trim());
      const pubkey = document.getElementById("key" + i).value.trim().toLowerCase();
      if (endpoint.protocol !== "https:" || endpoint.href !== endpoint.origin + "/" ||
          !/^[0-9a-f]{64}$/.test(pubkey)) throw new Error("Invalid witness origin or public key.");
      return {origin: endpoint.origin, pubkey};
    });
    if (new Set([url.hostname, ...witnesses.map(w => new URL(w.origin).hostname)]).size !== 3 ||
        witnesses[0].pubkey === witnesses[1].pubkey) throw new Error("Use independent witness hosts and keys.");
    const policy = JSON.stringify(witnesses);
    if (stored && policy !== stored) throw new Error("Witness pins differ from this profile's saved policy.");
    const origins = [url.origin, ...witnesses.map(w => w.origin)].map(origin => "https://" + new URL(origin).hostname + "/*");
    const allowed = await (globalThis.browser ?? chrome).permissions.request({origins});
    if (!allowed) throw new Error("Service access was declined.");
    localStorage.setItem("serviceOrigin", url.origin);
    localStorage.setItem("witnessOperators", policy);
    input.value = "";
    location.replace("index.html" + url.hash);
  } catch (error) {
    status.textContent = error instanceof TypeError ? "Enter a valid HTTPS address." : error.message;
  }
});
