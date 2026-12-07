async function parse(res) {
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (!res.ok) {
    const d = data && data.detail;
    throw new Error(typeof d === "string" ? d : d ? JSON.stringify(d) : `${res.status} ${res.statusText}`);
  }
  return data ?? text;
}
const net = (p) => p.catch((e) => { if (e instanceof TypeError) throw new Error("Cannot reach the CryptoBOM-Guard server. Start it with: uvicorn main:app --host 127.0.0.1 --port 8765"); throw e; });

export const postJSON = (url, body) => net(fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(parse));
export const postForm = (url, form) => net(fetch(url, { method: "POST", body: form }).then(parse));
export const getJSON = (url) => net(fetch(url).then(parse));
export const getText = (url) => net(fetch(url).then(parse));
export const del = (url) => net(fetch(url, { method: "DELETE" }).then(parse));
