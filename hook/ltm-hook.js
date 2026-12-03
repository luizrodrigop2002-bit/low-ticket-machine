#!/usr/bin/env node
// Hook SessionStart do Claude Code: valida a licenca e materializa os agentes (decifrados, com marca d'agua).
// Sem licenca valida: remove os agentes instalados. Saida em texto simples (entra no contexto da sessao).
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
let C; try { C = require('./ltm-client'); } catch { C = require('../client/ltm-client'); }

const HOME = process.env.LTM_HOME || path.join(os.homedir(), '.ltm');
const AGENTS = process.env.LTM_AGENTS_DIR || path.join(os.homedir(), '.claude', 'agents');
const say = (m) => console.log('[Low Ticket Machine] ' + m);
const rd = (f, d) => { try { return JSON.parse(fs.readFileSync(path.join(HOME, f), 'utf8')); } catch { return d; } };
const wr = (f, o) => fs.writeFileSync(path.join(HOME, f), JSON.stringify(o, null, 2), { mode: 0o600 });
const MARK = /LTM#\d+/;

function removeInstalled(why) {
  const inst = rd('installed.json', { files: [] });
  let n = 0;
  for (const f of inst.files) {
    const p = path.join(AGENTS, f);
    try { if (MARK.test(fs.readFileSync(p, 'utf8')) || C.findMark(fs.readFileSync(p, 'utf8'))) { fs.unlinkSync(p); n++; } } catch { /* ja removido */ }
  }
  wr('installed.json', { files: [] });
  if (n) say(`${n} agentes desativados (${why}).`);
}

function pullRepo() {
  const repo = path.join(HOME, 'repo'); const stamp = path.join(HOME, 'last-pull');
  try { if (Date.now() - fs.statSync(stamp).mtimeMs < 6 * 3600e3) return; } catch { /* primeira vez */ }
  try { execFileSync('git', ['-C', repo, 'pull', '--ff-only', '-q'], { timeout: 25000, stdio: 'ignore' }); fs.writeFileSync(stamp, ''); } catch { /* sem rede ou sem acesso: segue com o que tem */ }
}

(async () => {
  const lic = rd('license.json', null);
  if (!lic || !lic.key || !lic.server) return say('Licenca nao instalada. Rode o instalador da Low Ticket Machine (veja a aula de instalacao).');
  const fp = C.fingerprint();
  const pub = fs.existsSync(path.join(HOME, 'pub.pem')) ? fs.readFileSync(path.join(HOME, 'pub.pem'), 'utf8') : null;
  let res;
  try { res = await C.call(lic.server, '/v1/content-key', { key: lic.key, fingerprint: fp }, 10000); }
  catch {
    const t = rd('token.json', null);
    if (t && pub && C.verifyToken(t.token, pub, fp)) return say('Sem internet agora, mas a licenca segue valida por ate 72 h desde a ultima conferencia.');
    removeInstalled('sem internet ha mais de 72 h');
    return say('Sem internet ha mais de 72 h: conecte para revalidar a licenca.');
  }
  const { status, body } = res;
  if (status === 403) { removeInstalled('licenca revogada'); return say('Licenca revogada (reembolso ou contestacao da compra). Os agentes foram desativados.'); }
  if (status === 409) { removeInstalled('outra maquina'); return say('Esta licenca esta ativa em outro computador. Para trocar de PC, fale com o suporte.'); }
  if (status === 404) { removeInstalled('chave invalida'); return say('Chave invalida. Reinstale com a chave do e-mail da compra.'); }
  if (status === 429) return say('Muitas tentativas de verificacao. Tente de novo em alguns minutos.');
  if (status !== 200 || !body.content_key) return say('Servidor de licencas indisponivel (' + status + '). Tente mais tarde.');
  if (!pub || !C.verifyToken(body.token, pub, fp)) return say('Assinatura da licenca nao confere. Reinstale a Low Ticket Machine.');
  wr('token.json', { token: body.token, at: new Date().toISOString() });

  pullRepo();
  const man = (() => { try { return JSON.parse(fs.readFileSync(path.join(HOME, 'repo', 'content', 'manifest.json'), 'utf8')); } catch { return null; } })();
  if (!man) return say('Licenca ativa, mas o conteudo ainda nao foi baixado do GitHub. Aceite o convite do GitHub e rode o instalador de novo.');
  fs.mkdirSync(AGENTS, { recursive: true });
  const installed = []; let novos = 0; let pulados = 0;
  for (const f of man.files) {
    const dest = path.join(AGENTS, path.basename(f.name));
    try {
      const plain = C.decrypt(fs.readFileSync(path.join(HOME, 'repo', 'content', f.enc)), body.content_key).toString('utf8');
      if (crypto.createHash('sha256').update(plain).digest('hex') !== f.sha256) throw new Error('integridade');
      const out = C.watermark(plain, body.mark);
      if (fs.existsSync(dest)) {
        const cur = fs.readFileSync(dest, 'utf8');
        if (!C.findMark(cur)) { pulados++; continue; } // arquivo do proprio aluno: nao sobrescreve
        if (cur === out) { installed.push(path.basename(f.name)); continue; }
      }
      fs.writeFileSync(dest, out); installed.push(path.basename(f.name)); novos++;
    } catch (e) { say(`Falha ao preparar ${f.name}: ${e.message}`); }
  }
  wr('installed.json', { files: installed, version: man.version });
  say(`Licenca ativa neste computador. ${installed.length} agentes prontos${novos ? ` (${novos} novos ou atualizados)` : ''}${pulados ? `; ${pulados} ignorados por ja existir arquivo seu com o mesmo nome` : ''}.`);
})().catch((e) => say('Erro inesperado: ' + e.message));
