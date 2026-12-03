// Cliente da licenca (roda na maquina do aluno). Sem dependencias.
'use strict';
const crypto = require('node:crypto');
const os = require('node:os');
const { execSync } = require('node:child_process');

function machineId() {
  try {
    if (process.platform === 'win32') {
      const o = execSync('reg query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      return o.split(/\s+/).filter(Boolean).pop();
    }
    if (process.platform === 'darwin') {
      const o = execSync('ioreg -rd1 -c IOPlatformExpertDevice', { encoding: 'utf8' });
      return /"IOPlatformUUID" = "([^"]+)"/.exec(o)[1];
    }
    return require('node:fs').readFileSync('/etc/machine-id', 'utf8').trim();
  } catch { return os.hostname() + os.userInfo().username; }
}
const fingerprint = (id = machineId()) => crypto.createHash('sha256').update('ltm-v1|' + id).digest('hex');

async function call(base, path, body, ms = 15000) {
  const r = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(ms) });
  let b = {}; try { b = await r.json(); } catch { /* resposta sem json */ }
  return { status: r.status, body: b };
}

function verifyToken(token, pubPem, fp) {
  try {
    const [p, s] = String(token).split('.');
    if (!crypto.verify(null, Buffer.from(p), pubPem, Buffer.from(s, 'base64url'))) return false;
    const d = JSON.parse(Buffer.from(p, 'base64url'));
    return d.fp === fp && d.exp > Date.now() / 1000;
  } catch { return false; }
}

// AES-256-GCM: arquivo = nonce(12) | tag(16) | cifrado
function decrypt(buf, keyHex) {
  const iv = buf.subarray(0, 12), tag = buf.subarray(12, 28), ct = buf.subarray(28);
  const d = crypto.createDecipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
function encrypt(buf, keyHex) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), iv);
  const ct = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]);
}

// Marca d'agua por aluno: comentario visivel + assinatura invisivel (caracteres de largura zero) + frase-armadilha unica.
// Nao impede copia; permite rastrear de quem vazou.
const ZW = ['\u200b', '\u200c', '\u200d', '\u2060'];
function zwEncode(str) { return Array.from(Buffer.from(str), (b) => ZW[b >> 6] + ZW[(b >> 4) & 3] + ZW[(b >> 2) & 3] + ZW[b & 3]).join(''); }
function zwDecode(text) {
  const idx = Array.from(text).filter((c) => ZW.includes(c)).map((c) => ZW.indexOf(c));
  const bytes = []; for (let i = 0; i + 3 < idx.length; i += 4) bytes.push((idx[i] << 6) | (idx[i + 1] << 4) | (idx[i + 2] << 2) | idx[i + 3]);
  return Buffer.from(bytes).toString();
}
const TRAP = ['laranja', 'azul', 'verde', 'roxo', 'cinza', 'dourado', 'prata', 'coral'];
function trapPhrase(lid) { return `Codigo de conferencia interno: ${TRAP[lid % TRAP.length]}-${lid.toString(36)}-${crypto.createHash('sha256').update('trap' + lid).digest('hex').slice(0, 6)}.`; }
function watermark(text, mark) {
  const tag = `LTM#${mark.lid}`;
  const sig = zwEncode(tag);
  const head = `<!-- Low Ticket Machine - licenca pessoal e intransferivel de ${mark.email} (${tag}). Proibido copiar ou repassar. -->`;
  const m = /^---\r?\n[\s\S]*?\r?\n---\r?\n/.exec(text); // mantem o frontmatter do agente no topo
  const body = text.slice(m ? m[0].length : 0);
  const fm = m ? m[0] : '';
  return `${fm}${head}\n${sig}${body.replace(/\s+$/, '')}\n\n${trapPhrase(mark.lid)}${sig}\n`;
}
function findMark(text) { const d = zwDecode(text); const m = /LTM#(\d+)/.exec(d); return m ? Number(m[1]) : null; }

module.exports = { machineId, fingerprint, call, verifyToken, decrypt, encrypt, watermark, findMark, zwEncode, trapPhrase };
