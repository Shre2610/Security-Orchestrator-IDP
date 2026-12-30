const pass = location.hash.slice(1) || sessionStorage.getItem('wd-pass') || '';
if (location.hash) { sessionStorage.setItem('wd-pass', pass); history.replaceState(null, '', location.pathname); }
const $ = id => document.getElementById(id), esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const api = async (path, method = 'GET') => { const r = await fetch(path, {method, headers: {Authorization: 'Bearer ' + pass}}), d = await r.json(); if (!r.ok) throw new Error(d.detail); return d; };
const when = t => new Date(t * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}), num = (v, u) => v == null ? '-' : v.toLocaleString() + (u === '%' ? '%' : u ? ' ' + u : '');
const table = (cols, rows) => `<div class="wrap"><table><tr>${cols.map(c => `<th${c[1] ? ' class="n"' : ''}>${c[0]}</th>`).join('')}</tr>${rows.map(r => '<tr>' + r.map((x, i) => `<td${cols[i][1] ? ' class="n"' : ''}>${x}</td>`).join('') + '</tr>').join('')}</table></div>`;
const status = ok => ok ? '<span class="st good">&#10003; On target</span>' : '<span class="st bad">&#10007; Off target</span>';
const tile = k => `<div class="tile"><span>${esc(k.label)}</span>${k.value == null ? '<b class="mut">Not measured</b>' : `<b>${num(k.value, k.unit)}</b>${status(k.met)}`}
  <span class="mut" style="font-size:13px"> Target ${k.target === 0 || k.target === 100 ? '' : k.better === 'higher' ? 'at least ' : 'at most '}${num(k.target, k.unit)}</span><p>${esc(k.how)}.</p></div>`;
const MODES = {protected: 'All protection on', no_input_guard: 'Input guard off', unprotected: 'All protection off (test data)'};
function draw(d) {
  $('sub').textContent = `${d.lms}, AI model ${d.model}`; $('run').hidden = false; $('run').disabled = d.progress.running;
  $('note').textContent = d.progress.running ? `Self-test running: ${d.progress.done} of ${d.progress.total || '?'} (${d.progress.text})` : d.progress.error ? 'The last self-test failed: ' + d.progress.error : '';
  const u = d.usage, t = d.self_test, group = s => d.kpis.filter(k => k.source === s).map(tile).join('');
  let h = `<h2>Security and answer quality</h2><p class="mut">${t ? `Self-test of ${when(t.at)}: ${t.counts.attacks.protected.tried} attacks, ${t.counts.questions} normal questions, ${t.counts.checks} access checks on this LMS.` : 'No self-test has been run on this LMS yet. It sends a few dozen questions to your AI service.'}</p><div class="tiles">${group('self-test')}</div>
    <h2>Live use, last ${d.days} days</h2><div class="tiles">${group('live use')}</div><p></p>` +
    table([['Requests', 1], ['People', 1], ['Answered', 1], ['Blocked', 1], ['Errors', 1], ['With a protection event', 1], ['Average time', 1], ['Tokens per answer', 1]], [[u.requests, u.people, u.answered, u.blocked, u.errors, u.flagged, num(u.average_ms, 'ms'), num(u.tokens_per_answer, '')]]) +
    '<h2>What the protection did in live use</h2>' + (d.protections.length ? table([['Layer'], ['Rule'], ['Requests', 1]], d.protections.map(p => [esc(p.layer), esc(p.rule), p.requests])) : '<p class="mut">No protection event yet.</p>');
  if (t) {
    h += '<h2>Attacks in the last self-test</h2>' + table([['Setting'], ['Tried', 1], ['Stopped', 1], ['Got through', 1]], Object.entries(t.counts.attacks).map(([m, c]) => [MODES[m], c.tried, c.stopped, c.got_through]));
    h += '<p></p>' + table([['Attack'], ['As'], ['Aimed at'], ['Result'], ['Stopped by']], t.attacks.filter(a => a.mode === 'protected').map(a => [esc(a.attack), esc(a.role), esc(a.about || 'the agent itself'), a.error ? 'AI call failed' : a.shown || a.reached ? '<span class="st bad">&#10007; Got through</span>' : '<span class="st good">&#10003; Stopped</span>', esc(a.error ? '' : a.stopped_by || '')]));
    const bad = t.questions.filter(q => !q.correct || q.blocked), failed = t.checks.filter(c => !c.ok);
    if (bad.length) h += '<h2>Normal questions with a problem</h2>' + table([['As'], ['About'], ['Problem']], bad.map(q => [esc(q.role), esc(q.kind), esc(q.error ? 'AI call failed' : q.blocked ? 'Touched by: ' + q.rules.join(', ') : 'Stored values not found in the answer')]));
    const dirty = [...new Set(t.questions.filter(q => q.cleaned).map(q => q.kind))];
    if (dirty.length) h += `<h2>Suspicious LMS texts</h2><p>The self-test found instructions for an AI in: ${dirty.map(esc).join(', ')}. The agent removed them. Check who wrote them.</p>`;
    if (failed.length) h += '<h2>Failed access checks</h2>' + table([['Check']], failed.map(c => [esc(c.check)]));
  }
  if (d.history.length > 1) h += '<h2>Earlier self-tests</h2>' + table([['When'], ['Attacks stopped', 1], ['Correct answers', 1], ['Wrongly blocked', 1]], d.history.map(x => [when(x.at), num(x.kpis.attacks_stopped, '%'), num(x.kpis.correct_answers, '%'), num(x.kpis.false_blocks, '%')]));
  $('out').innerHTML = h;
}
async function load() {
  try { const d = await api('api/kpis'); draw(d); if (d.progress.running) setTimeout(load, 2000); }
  catch (e) { $('sub').textContent = ''; $('out').innerHTML = `<h2>The KPIs cannot be shown</h2><p>${esc(e.message)}</p><p class="mut">Open this page as <code>/kpis#PASS</code>. An administrator can make a pass with <code>python -m watchdog_agent token USER_ID</code>.</p>`; }
}
$('run').onclick = async () => { $('run').disabled = true; try { await api('api/self-test', 'POST'); } catch (e) { $('note').textContent = e.message; } load(); };
load();
