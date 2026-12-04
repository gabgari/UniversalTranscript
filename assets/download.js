/* Universal Transcript — password-protected download.
 * The installer is stored only encrypted (AES-256-GCM, 64 MiB parts). The key is derived in the
 * browser from the password with PBKDF2-SHA256; the password itself is not stored anywhere. */
const LTDownload = (() => {
  const enc = new TextEncoder();
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  let manifest = null;

  async function loadManifest(base = '') {
    if (!manifest) {
      const r = await fetch(base + 'dl/manifest.json', {cache: 'no-store'});
      if (!r.ok) throw new Error('No se pudo leer el paquete de descarga (HTTP ' + r.status + ').');
      manifest = await r.json();
    }
    return manifest;
  }

  function nonce(prefix, i) {
    const n = new Uint8Array(12);
    n.set(prefix, 0);
    new DataView(n.buffer).setUint32(8, i >>> 0, false);
    return n;
  }

  async function deriveKey(password, m) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      {name: 'PBKDF2', salt: b64(m.salt), iterations: m.iterations, hash: 'SHA-256'},
      base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  }

  /** Returns a session object if the password is right, otherwise null. */
  async function unlock(password, base = '') {
    const m = await loadManifest(base);
    const key = await deriveKey(password, m);
    const prefix = b64(m.nonce_prefix);
    try {
      await crypto.subtle.decrypt({name: 'AES-GCM', iv: nonce(prefix, 0xFFFFFFFF), additionalData: enc.encode('check')},
                                  key, b64(m.check));
    } catch (e) {
      return null;
    }
    return {key, m, prefix};
  }

  /** Downloads + decrypts every part. onProgress(fraction, stage). Returns a Blob. */
  async function download(session, onProgress = () => {}, base = '') {
    const {key, m, prefix} = session;
    const n = m.parts.length;
    const total = m.part_sizes.reduce((a, b) => a + b, 0);
    let done = 0;
    const out = [];
    for (let i = 0; i < n; i++) {
      const resp = await fetch(base + m.parts[i]);
      if (!resp.ok) throw new Error('Error al descargar la parte ' + (i + 1) + ' (HTTP ' + resp.status + ').');
      const reader = resp.body.getReader();
      const chunks = [];
      let got = 0;
      for (;;) {
        const {done: end, value} = await reader.read();
        if (end) break;
        chunks.push(value);
        got += value.length;
        onProgress((done + got) / total, 'download');
      }
      const buf = new Uint8Array(got);
      let o = 0;
      for (const c of chunks) { buf.set(c, o); o += c.length; }
      chunks.length = 0;
      done += got;
      onProgress(done / total, 'decrypt');
      const plain = await crypto.subtle.decrypt(
        {name: 'AES-GCM', iv: nonce(prefix, i), additionalData: enc.encode(i + '/' + n)}, key, buf);
      out.push(new Blob([plain]));
    }
    const blob = new Blob(out, {type: 'application/octet-stream'});
    if (blob.size !== m.size) throw new Error('El archivo descargado está incompleto.');
    return blob;
  }

  function save(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 120000);
  }

  return {loadManifest, unlock, download, save};
})();
window.LTDownload = LTDownload;
