// Browser engine for the File Integrity Monitor demo.
// Hashing uses SubtleCrypto (SHA-256), the same algorithm as fim.py.
(function (root) {
  const MAX_BYTES = 64 * 1024 * 1024; // per-file safety cap for a browser demo

  function hex(buf) {
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
  }

  async function hashBytes(arrayBuffer) {
    const subtle = (root.crypto && root.crypto.subtle) || (typeof crypto !== "undefined" && crypto.subtle);
    if (!subtle) throw new Error("This browser cannot hash files (no Web Crypto API). Try a recent Chrome, Edge, Firefox or Safari on a secure page.");
    const digest = await subtle.digest("SHA-256", arrayBuffer);
    return hex(digest);
  }

  // Same rules as fim.compare(): delete+add with identical content = MOVED.
  function compareMaps(oldMap, newMap) {
    const oldP = Object.keys(oldMap), newP = Object.keys(newMap);
    const inOld = new Set(oldP), inNew = new Set(newP);
    const modified = oldP.filter(p => inNew.has(p) && (oldMap[p].sha256 !== newMap[p].sha256 || (oldMap[p].type || "file") !== (newMap[p].type || "file"))).sort();
    let added = newP.filter(p => !inOld.has(p)).sort();
    const deleted = oldP.filter(p => !inNew.has(p)).sort();
    const byHash = new Map();
    added.forEach(p => { const h = newMap[p].sha256; if (!byHash.has(h)) byHash.set(h, []); byHash.get(h).push(p); });
    const moved = [], stillDeleted = [];
    deleted.forEach(p => {
      const cands = byHash.get(oldMap[p].sha256);
      const size = oldMap[p].size || 0;
      if (cands && cands.length && (oldMap[p].type || "file") === "file" && size > 0) {
        moved.push({ from: p, to: cands.shift() });
      } else stillDeleted.push(p);
    });
    const movedTo = new Set(moved.map(m => m.to));
    added = added.filter(p => !movedTo.has(p));
    moved.sort((a, b) => (a.from < b.from ? -1 : a.from > b.from ? 1 : 0));
    return { modified, added, deleted: stillDeleted, moved };
  }

  function summarize(diff) {
    return diff.modified.length + diff.added.length + diff.deleted.length + diff.moved.length;
  }

  // Build a snapshot map from <input webkitdirectory> FileList entries.
  async function snapshotFromFiles(fileList) {
    const map = {};
    const errors = [];
    for (const f of fileList) {
      const rel = (f.webkitRelativePath || f.name).split("/").slice(1).join("/") || f.name;
      try {
        if (f.size > MAX_BYTES) { errors.push({ path: rel, error: "skipped: larger than 64 MB" }); continue; }
        map[rel] = { sha256: await hashBytes(await f.arrayBuffer()), size: f.size, type: "file" };
      } catch (e) {
        errors.push({ path: rel, error: e.message || String(e) });
      }
    }
    return { files: map, errors };
  }

  function storageKey(name) { return "fim-snapshot:" + name; }

  function saveSnapshot(name, snap) {
    const payload = JSON.stringify({ saved: new Date().toISOString(), files: snap.files });
    try { root.localStorage.setItem(storageKey(name), payload); return true; }
    catch (e) { throw new Error("Could not save the snapshot: this folder is too large for browser storage (about 5 MB). Try a smaller folder."); }
  }

  function loadSnapshot(name) {
    const raw = root.localStorage.getItem(storageKey(name));
    if (!raw) return null;
    try {
      const d = JSON.parse(raw);
      return d && d.files ? d : null;
    } catch (e) { return null; }
  }

  function clearSnapshot(name) { root.localStorage.removeItem(storageKey(name)); }

  root.FimEngine = { hashBytes, compareMaps, summarize, snapshotFromFiles, saveSnapshot, loadSnapshot, clearSnapshot, MAX_BYTES };
})(typeof window !== "undefined" ? window : globalThis);
