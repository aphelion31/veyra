export class VeyraClient {
  constructor(baseUrl = "http://127.0.0.1:8080", options = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, "");
    this.apiKey = options.apiKey ? String(options.apiKey).trim() : "";
    this.timeoutMs = options.timeoutMs ?? 5000;
  }

  async lookup(ip = "", query = {}) {
    const cleanIp = String(ip).trim();
    const qs = new URLSearchParams();
    if (query.source) qs.set("source", query.source);
    if (query.rdap === false) qs.set("rdap", "false");
    if (query.refresh) qs.set("refresh", "true");
    const suffix = qs.toString() ? `?${qs}` : "";
    const path = cleanIp ? `/api/lookup/${encodeURIComponent(cleanIp)}` : "/api/lookup/";
    return this.#requestJson(`${path}${suffix}`);
  }

  async field(ip, fieldName) {
    const path = `/api/lookup/${encodeURIComponent(String(ip).trim())}/${encodeURIComponent(fieldName)}`;
    const res = await fetch(`${this.baseUrl}${path}`, {
      headers: this.#headers(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new Error(`Veyra ${path} failed with HTTP ${res.status}`);
    return res.text();
  }

  async bulk(ips) {
    return this.#requestJson("/api/lookup", {
      method: "POST",
      headers: { ...this.#headers(), "Content-Type": "application/json" },
      body: JSON.stringify(ips),
    });
  }

  async citGeoIp(ip) {
    return this.#requestJson(`/${encodeURIComponent(String(ip).trim())}`);
  }

  #headers() {
    return this.apiKey ? { "X-API-Key": this.apiKey } : {};
  }

  async #requestJson(path, init = {}) {
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: { ...this.#headers(), ...(init.headers || {}) },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new Error(`Veyra ${path} failed with HTTP ${res.status}`);
    return res.json();
  }
}
