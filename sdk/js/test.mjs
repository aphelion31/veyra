import assert from "node:assert/strict";
import http from "node:http";
import { VeyraClient } from "./src/index.mjs";

const server = http.createServer((req, res) => {
  assert.equal(req.headers["x-api-key"], "veyra_k_test");
  if (req.url === "/api/lookup/8.8.8.8") {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ ip: "8.8.8.8", city: "Mountain View", country_code: "US" }));
    return;
  }
  if (req.url === "/api/lookup/8.8.8.8/city") {
    res.end("Mountain View");
    return;
  }
  res.statusCode = 404;
  res.end();
});

await new Promise((r) => server.listen(0, "127.0.0.1", r));
try {
  const { port } = server.address();
  const client = new VeyraClient(`http://127.0.0.1:${port}/`, { apiKey: "veyra_k_test" });
  const loc = await client.lookup("8.8.8.8");
  assert.equal(loc.city, "Mountain View");
  assert.equal(await client.field("8.8.8.8", "city"), "Mountain View");
  console.log("PASS: @aphelion31/veyra JS SDK");
} finally {
  server.close();
}
