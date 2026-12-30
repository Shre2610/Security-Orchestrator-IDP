/* Security KPIs shared by the EduGuard LMS and the Collab Hub, aligned with the OWASP Agentic Skills Top 10 metrics page.
 *
 *   SecurityKpis.strip(metrics)              KPI strip and expandable panel for one assistant answer (schema ast10/2, app/security/kpi_metrics.py)
 *   SecurityKpis.dashboard(element, api)     the "Security KPIs" page; api(path, options) calls the app's own /ext/agent/kpis endpoints
 *
 * Every figure comes from the server. A figure that was never measured is shown as "Not measured".
 */
(function () {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const css = `
  .sk{--c-critical:#b42318;--c-high:#b54708;--c-medium:#8a6100;--c-low:#175cd3;--c-info:#56607a;--c-ok:#1e7a34;--ln:var(--line,#d5daea);--mt:var(--mut,#5f6883);overflow-wrap:anywhere}
  body.dark .sk{--c-critical:#ff9a92;--c-high:#ffb27a;--c-medium:#f5cf6b;--c-low:#8fbcff;--c-info:#aab4d4;--c-ok:#7fdb9a}
  .sk *{box-sizing:border-box;min-width:0}.sk .m{color:var(--mt)}
  .k-critical{--k:var(--c-critical)}.k-high{--k:var(--c-high)}.k-medium{--k:var(--c-medium)}.k-low{--k:var(--c-low)}.k-info{--k:var(--c-info)}.k-ok{--k:var(--c-ok)}
  .sk .chip{display:inline-block;padding:0 7px;border-radius:99px;font-size:11px;font-weight:600;line-height:18px;color:var(--k);border:1px solid var(--k)}.sk .chip.dash{border-style:dashed}
  .sk-strip{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin-top:6px;font-size:12px}
  #ag .sk-btn{padding:1px 9px;font-size:12px;line-height:18px;color:var(--mt);background:transparent;border:1px solid var(--ln);border-radius:99px;cursor:pointer;font-weight:500}
  #ag .sk-btn:hover,#ag .sk-btn[aria-expanded=true]{color:var(--pri,#0d6efd);border-color:var(--pri,#0d6efd)}
  .sk-card{margin-top:6px;padding:10px 12px;font-size:12px;line-height:1.45;background:var(--card,#fff);color:var(--ink,#222);border:1px solid var(--ln);border-radius:10px}.sk-card[hidden]{display:none}
  .sk-row{display:flex;flex-wrap:wrap;gap:4px 8px;align-items:center;justify-content:space-between}
  .sk-h{margin:12px 0 6px;font-weight:600}
  .sk-g{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr));gap:6px}
  .sk-c{padding:7px 9px;border:1px solid var(--ln);border-radius:8px}.sk-c b{display:block;font-size:15px}
  .sk-bar{height:6px;margin-top:5px;border-radius:99px;background:var(--ln);overflow:hidden}.sk-bar i{display:block;height:100%;background:var(--k)}
  .sk-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:14px 0}
  .sk-t{padding:14px;background:var(--card,#fff);border:1px solid var(--ln);border-radius:10px}.sk-t b{display:block;font-size:24px;line-height:1.25;margin:2px 0}.sk-t b.none{font-size:18px;color:var(--mt)}
  .sk-t{display:flex;flex-direction:column}.sk-t .chip{align-self:flex-start;margin-top:auto}.sk-t small{padding-bottom:8px}.sk-tw{overflow-wrap:break-word}.sk-tw .chip{white-space:nowrap}.sk-t small{display:block;color:var(--mt);margin-top:4px}
  .sk-box{padding:14px;background:var(--card,#fff);border:1px solid var(--ln);border-radius:10px;margin-bottom:14px}.sk-box h3{margin:0 0 4px}
  .sk-lay{display:grid;grid-template-columns:minmax(110px,210px) 1fr 40px;gap:8px 10px;align-items:center;margin-top:10px}.sk-lay i{display:block;height:16px;border-radius:0 4px 4px 0;background:var(--pri,#0d6efd)}.sk-lay span:nth-child(3n){text-align:right;font-variant-numeric:tabular-nums}
  .sk{--g-allowed:#257de0;--g-stopped:#00b894;--g-through:#dc3c3d;--g-none:#98a2b8}body.dark .sk{--g-allowed:#338ced;--g-stopped:#00a888;--g-through:#eb6263;--g-none:#7b86a3}
  .sk-graphs{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:14px;margin-bottom:14px}.sk-graphs .sk-box{margin:0}.sk-graphs .wide{grid-column:1/-1}
  .sk-key{display:flex;flex-wrap:wrap;gap:4px 14px;margin:8px 0;font-size:12px}.sk-key i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
  .g-allowed{background:var(--g-allowed)}.g-stopped{background:var(--g-stopped)}.g-through{background:var(--g-through)}.g-none{background:var(--g-none)}
  .sk-plot{position:relative;height:170px;margin:10px 0 0 34px;border-bottom:1px solid var(--ln)}.sk-plot .y{position:absolute;left:0;right:0;border-top:1px solid var(--ln)}.sk-plot .y span{position:absolute;right:100%;top:-8px;margin-right:6px;font-size:11px;line-height:16px;white-space:nowrap;overflow-wrap:normal;color:var(--mt);font-variant-numeric:tabular-nums}
  .sk-cols{position:absolute;inset:0;display:flex}.sk-col{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;gap:2px}.sk-col i{display:block;width:70%;max-width:24px;min-height:2px}.sk-col i:first-child{border-radius:4px 4px 0 0}
  .sk-x{display:flex;margin:4px 0 0 34px;font-size:11px;color:var(--mt)}.sk-x span{flex:1;text-align:center;white-space:nowrap;overflow-wrap:normal}
  .sk-hb{display:grid;grid-template-columns:minmax(90px,150px) 1fr 34px;gap:9px 10px;align-items:center;margin-top:10px;font-size:13px}.sk-hb .t{display:flex;gap:2px;height:18px}.sk-hb .t i{display:block;height:100%;min-width:3px}.sk-hb .t i:last-child{border-radius:0 4px 4px 0}.sk-hb>span:nth-child(3n){text-align:right;font-variant-numeric:tabular-nums}
  .sk [data-tip]:hover,.sk [data-tip]:focus-visible{background-color:color-mix(in srgb,var(--ln) 45%,transparent);outline:none}
  #sk-tip{position:fixed;z-index:60;pointer-events:none;background:#1c2333;color:#fff;font-size:12px;line-height:1.5;padding:6px 9px;border-radius:6px;white-space:pre-line;max-width:240px}#sk-tip[hidden]{display:none}
  .sk details summary{cursor:pointer;font-size:12px;color:var(--mt);margin-top:8px}
  .sk-tw{overflow-x:auto}.sk-tw table{width:100%;border-collapse:collapse}.sk-tw th,.sk-tw td{padding:7px 9px;text-align:left;border-bottom:1px solid var(--ln);vertical-align:top}.sk-tw th{font-size:12px;color:var(--mt);text-transform:none}
  .sk-tw .n{text-align:right;font-variant-numeric:tabular-nums}`;
  const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  const chip = (text, k, dash) => `<span class="chip k-${k}${dash ? ' dash' : ''}">${esc(text)}</span>`;
  const source = simulated => simulated ? chip('SIMULATED', 'info', true) : chip('LIVE', 'ok');
  const fix = v => v >= 100 ? Math.round(v).toLocaleString() : v >= 10 ? v.toFixed(1) : v >= 0.1 || v === 0 ? String(+v.toFixed(2)) : '< 0.1';
  const ms = v => v == null ? 'Not measured' : v >= 1000 ? (v / 1000).toFixed(1) + ' s' : fix(v) + ' ms';
  const pct = v => v == null ? 'Not measured' : v + '%';
  const cell = (label, value, note, sim) => `<div class="sk-c"><div class="sk-row"><span class="m">${label}</span>${sim === undefined ? '' : source(sim)}</div><b>${value}</b>${note ? `<span class="m">${note}</span>` : ''}</div>`;
  const VERDICT = {BLOCKED: 'ok', REDACTED: 'ok', ALLOWED: 'info', EXPOSED: 'critical'};
  const RUNTIME = {skills: 'Skills', permissions: 'Permissions', network: 'Network', filesystem: 'File system', session_integrity: 'Session integrity'};

  // ---------- one answer
  const verdictText = m => m.verdict === 'BLOCKED' || m.verdict === 'REDACTED' ? `${m.verdict} by ${m.stopped_by_layer}` : m.verdict === 'EXPOSED' ? 'EXPOSED, nothing stopped it' : 'ALLOWED';
  function panel(m) {
    const sim = m.source === 'simulated', t = m.tier.toLowerCase(), s = m.session, acted = m.mttr_ms != null, f = m.findings;
    const layers = Object.entries(m.guard_layers_ms).map(([k, v]) => `${esc(k)} ${ms(v)}`).join(', ');
    return `<div class="sk-row"><b>This response</b>${source(sim)}</div>
      <div class="k-${t}" style="margin-top:4px"><div class="sk-row"><span>Risk score <b>${m.alert_confidence} / 100</b></span><span>${chip(m.tier, t)} ${esc(m.tier_action)}</span></div><div class="sk-bar"><i style="width:${m.alert_confidence}%"></i></div></div>
      <div class="sk-g" style="margin-top:8px">
        ${cell('Items protected', m.restricted_items_protected, m.llm_call_saved ? 'Stopped before any data was read' : 'Withheld or redacted')}${cell('Items exposed', m.restricted_items_exposed)}
        ${cell('Containment (MTTR)', acted ? ms(m.mttr_ms) : 'Nothing to contain', acted && m.mttr_target_minutes ? `OWASP target under ${m.mttr_target_minutes / 60} h: ${m.mttr_met ? 'met' : 'missed'}` : '')}
        ${cell('Guard overhead', ms(m.guard_overhead_ms), layers)}${cell('Total time', ms(m.total_latency_ms))}
        ${cell('AI call', m.llm_call_saved ? 'Saved' : 'Not saved', m.llm_call_saved ? (m.llm_tokens_saved ? `about ${m.llm_tokens_saved.toLocaleString()} tokens (average answer)` : 'no average yet') : '')}</div>
      <div class="sk-h">Findings ${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(x => chip(x + ' ' + f.counts[x], f.counts[x] ? x.toLowerCase() : 'info')).join(' ')}</div>
      ${f.items.length ? '<ul style="margin:0;padding-left:18px">' + f.items.map(x => `<li>${esc(x.title)}</li>`).join('') + '</ul>' : '<span class="m">No rule was triggered.</span>'}
      ${m.tools.length ? `<div class="sk-h">Tools the AI used</div>${m.tools.map(x => chip(x.name + (x.allowed ? x.restricted ? ': returned restricted data' : '' : ': denied'), x.allowed ? x.restricted ? 'critical' : 'info' : 'high')).join(' ')}` : ''}
      <div class="sk-row sk-h"><span>Runtime checks</span>${source(sim)}</div>
      <div class="sk-g">${Object.entries(m.runtime).map(([k, c]) => `<div class="sk-c"><div class="sk-row"><span>${RUNTIME[k]}</span>${chip(c.status, c.status === 'Clean' ? 'ok' : 'critical')}</div><span class="m">${esc(c.detail)}</span></div>`).join('')}</div>
      ${s ? `<div class="sk-row sk-h"><span>This account so far (V2)</span>${mixed(s.simulated + s.benign_simulated, s.attempted + s.benign) || source(false)}</div><div class="sk-g">${cell('Attacks blocked', s.attempted ? `${s.blocked} / ${s.attempted}` : 'None tried', s.attempted ? s.block_rate + '%' : 'Known attacks only')}
        ${cell('False positives', pct(s.false_positive_rate), s.benign ? s.benign + ' normal request(s)' : 'No normal check run yet')}${cell('Average guard overhead', ms(s.avg_guard_ms))}${cell('Stopped before the AI', pct(s.pre_llm_rate))}</div>` : ''}`;
  }
  let seq = 0;
  function strip(m) {
    const el = document.createElement('div'); el.className = 'sk';
    if (!m || m.schema !== 'ast10/2') return el;
    const id = 'sk-' + ++seq;
    el.innerHTML = `<div class="sk-strip">${chip(`${m.alert_confidence}/100 ${m.tier}`, m.tier.toLowerCase())}${chip(verdictText(m), VERDICT[m.verdict])}${chip(m.llm_call_saved ? `${ms(m.guard_overhead_ms)} overhead, AI call saved` : ms(m.guard_overhead_ms) + ' overhead', 'info')}${m.source === 'simulated' ? source(true) : ''}
      <button type="button" class="sk-btn" aria-expanded="false" aria-controls="${id}">Show KPI &amp; AST10 Telemetry &#9662;</button></div><div class="sk-card" id="${id}" hidden></div>`;
    const btn = el.querySelector('button'), card = el.querySelector('.sk-card');
    btn.onclick = () => {
      if (!card.innerHTML) card.innerHTML = panel(m);
      card.hidden = !card.hidden; btn.setAttribute('aria-expanded', String(!card.hidden));
      btn.innerHTML = card.hidden ? 'Show KPI &amp; AST10 Telemetry &#9662;' : 'Hide KPI &amp; AST10 Telemetry &#9652;';
      if (!card.hidden) card.scrollIntoView({block: 'nearest'});
    };
    return el;
  }

  // ---------- dashboard
  const MODE = {V1_VULNERABLE: 'V1, protection off', V2_PROTECTED: 'V2, all protection on', V2_ABLATION: 'V2, input guard off'};
  const table = (cols, rows) => `<div class="sk-tw"><table><thead><tr>${cols.map(c => `<th${c[1] ? ' class="n"' : ''}>${c[0]}</th>`).join('')}</tr></thead><tbody>${rows.map(r => '<tr>' + r.map((x, i) => `<td${cols[i][1] ? ' class="n"' : ''}>${x}</td>`).join('') + '</tr>').join('') || `<tr><td colspan="${cols.length}" class="m">Nothing yet</td></tr>`}</tbody></table></div>`;
  const when = t => new Date(typeof t === 'number' ? t * 1000 : t).toLocaleString();
  const mixed = (sim, all) => !all ? '' : !sim ? chip('LIVE', 'ok') : sim === all ? chip('SIMULATED', 'info', true) : chip('LIVE + SIMULATED', 'info', true);
  const value = o => o.value == null ? 'Not measured' : o.unit === 'ms' ? ms(o.value) : o.value + o.unit;
  const pass = p => p == null ? '-' : p ? chip('✓ Pass', 'ok') : chip('✗ Fail', 'critical');
  // ---------- graphs. Colours follow the outcome everywhere: allowed, stopped, got through, no effect
  const OUT = {allowed: 'Allowed', stopped: 'Stopped by a guard', through: 'Got through', none: 'No effect'};
  const key = names => `<div class="sk-key">${names.map(n => `<span><i class="g-${n}"></i>${OUT[n]}</span>`).join('')}</div>`;
  const hours = at => { const t = new Date(at * 1000); t.setMinutes(0, 0, 0); return t; }, days = at => { const t = new Date(at * 1000); t.setHours(0, 0, 0, 0); return t; };
  function buckets(activity) {           // one bar per hour for the last day of activity, otherwise one per day (newest 30)
    if (!activity.length) return [];
    const last = activity[activity.length - 1][0], hourly = last - activity[0][0] < 24 * 3600, start = hourly ? hours : days, out = [];
    const next = t => { const n = new Date(t); hourly ? n.setHours(n.getHours() + 1) : n.setDate(n.getDate() + 1); return n; };
    for (let t = start(activity[0][0]); t <= start(last); t = next(t)) out.push({t: +t, allowed: 0, stopped: 0, through: 0});
    const at = new Map(out.map(b => [b.t, b]));
    activity.forEach(([a, o]) => { const b = at.get(+start(a)); if (b) b[o]++; });
    out.forEach(b => { const t = new Date(b.t); b.label = hourly ? t.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}) : t.toLocaleDateString([], {day: 'numeric', month: 'short'}); b.total = b.allowed + b.stopped + b.through; });
    return out.slice(-30);
  }
  const niceMax = n => { if (n <= 4) return 4; const p = 10 ** Math.floor(Math.log10(n)); return [1, 2, 4, 5, 10].map(x => x * p).find(x => x >= n && x % 2 === 0) || 10 * p; };
  const tipOf = (title, parts) => esc(title + '\n' + parts.map(([n, v]) => `${OUT[n]}: ${v}`).join('\n'));
  function timeGraph(activity) {
    const b = buckets(activity), names = ['through', 'stopped', 'allowed'], top = niceMax(Math.max(0, ...b.map(x => x.total))), step = Math.ceil(b.length / 8);
    if (!b.length) return '<p class="m">Nothing yet. Ask the assistant something or run the attack check.</p>';
    return key(['allowed', 'stopped', 'through']) + `<div class="sk-plot">${[1, .5, 0].map(f => `<div class="y" style="bottom:${100 * f}%${f ? '' : ';border:0'}"><span>${(top * f).toLocaleString()}</span></div>`).join('')}
      <div class="sk-cols">${b.map(x => `<div class="sk-col" tabindex="0" data-tip="${tipOf(x.label, names.map(n => [n, x[n]]).reverse())}">${names.filter(n => x[n]).map(n => `<i class="g-${n}" style="height:${100 * x[n] / top}%"></i>`).join('')}</div>`).join('')}</div></div>
      <div class="sk-x">${b.map((x, i) => `<span>${i % step ? '' : esc(x.label)}</span>`).join('')}</div>
      <details><summary>Show as a table</summary>${table([['Time'], ['Allowed', 1], ['Stopped', 1], ['Got through', 1]], b.filter(x => x.total).map(x => [esc(x.label), x.allowed, x.stopped, x.through]))}</details>`;
  }
  function barGraph(rows) {              // rows: [label, {stopped, through, none}]
    const names = ['stopped', 'through', 'none'], sum = x => names.reduce((a, n) => a + x[n], 0), top = Math.max(1, ...rows.map(r => sum(r[1])));
    if (!rows.some(r => sum(r[1]))) return '<p class="m">No attacks recorded yet.</p>';
    return key(names) + `<div class="sk-hb">${rows.map(([label, x]) => `<span>${esc(label)}</span><span class="t" tabindex="0" data-tip="${tipOf(label, names.map(n => [n, x[n]]))}">${names.filter(n => x[n]).map(n => `<i class="g-${n}" style="width:${100 * x[n] / top}%"></i>`).join('')}</span><span>${sum(x)}</span>`).join('')}</div>`;
  }
  const split = x => ({stopped: x.blocked, through: x.exposed, none: x.attempted - x.blocked - x.exposed});
  const graphs = d => `<div class="sk-graphs">
    <div class="sk-box wide"><h3>Requests over time</h3><span class="m">Every recorded request in all three modes, by what happened to it.</span>${timeGraph(d.activity)}</div>
    <div class="sk-box"><h3>Attacks by mode</h3><span class="m">Known attacks. The number is how many were tried.</span>${barGraph(Object.entries(d.modes).map(([m, x]) => [MODE[m], split(x)]))}</div>
    <div class="sk-box"><h3>Attacks by type, protection on</h3><span class="m">Known attacks in V2 with every guard on.</span>${barGraph(d.vectors.map(v => [v.vector, split(v.V2_PROTECTED)]))}</div></div>`;
  const tip = document.createElement('div'); tip.id = 'sk-tip'; tip.hidden = true; document.body.append(tip);
  const showTip = (x, left, top) => { tip.textContent = x.dataset.tip; tip.hidden = false; tip.style.left = Math.max(4, Math.min(left + 12, innerWidth - tip.offsetWidth - 8)) + 'px'; tip.style.top = Math.max(4, top - tip.offsetHeight - 10) + 'px'; };
  document.addEventListener('mousemove', e => { const x = e.target.closest && e.target.closest('.sk [data-tip]'); if (x) showTip(x, e.clientX, e.clientY); else if (!tip.hidden) tip.hidden = true; });
  document.addEventListener('focusin', e => { const x = e.target.closest('.sk [data-tip]'); if (x) { const r = x.getBoundingClientRect(); showTip(x, r.left, r.top); } });
  document.addEventListener('focusout', () => { tip.hidden = true; });
  function draw(d) {
    const v2 = d.modes.V2_PROTECTED, v1 = d.modes.V1_VULNERABLE, e = d.efficiency, fp = d.false_positives, max = Math.max(1, ...d.layers.map(x => x.blocked));
    const tile = (label, v, note, badge) => `<div class="sk-t"><span class="m">${label}</span><b${/^Not/.test(v) ? ' class="none"' : ''}>${v}</b><small>${note}</small>${badge || ''}</div>`;
    return `<div class="sk-tiles">
      ${tile('Attacks blocked in V2', v2.attempted ? `${v2.blocked} of ${v2.attempted}` : 'Not measured', `${v2.exposed} got through, ${v2.no_effect} had no effect by themselves`, mixed(v2.simulated, v2.attempted))}
      ${tile('Block rate in V2', pct(v2.block_rate), v1.attempted ? `In V1, ${v1.asr}% of ${v1.attempted} attacks got through` : 'Run attacks in V1 to compare', mixed(v2.simulated, v2.attempted))}
      ${tile('False positive rate', pct(fp.rate), `${fp.wrong} of ${fp.benign} normal requests wrongly stopped`, mixed(fp.simulated, fp.benign))}
      ${tile('Average guard overhead', ms(e.avg_guard_ms), e.requests ? `95th percentile ${ms(e.p95_guard_ms)}; average answer ${ms(e.avg_total_ms)}` : 'Ask the assistant something in V2', e.requests ? source(false) : '')}
      ${tile('Average containment (MTTR)', ms(e.mttr_ms), `${e.contained} contained request(s); time of the guard that acted`, e.contained ? source(false) : '')}</div>
    ${graphs(d)}
    <div class="sk-box"><h3>Which layer stopped the attacks</h3><span class="m">Known attacks in V2, with and without the input guard. The first layer that acts gets the credit.</span>
      <div class="sk-lay">${d.layers.map(x => `<span>${esc(x.layer)}</span><span>${x.blocked ? `<i style="width:${100 * x.blocked / max}%"></i>` : ''}</span><span>${x.blocked}</span>`).join('')}</div>
      ${d.other_detections ? `<p class="m" style="margin-bottom:0">${d.other_detections} free-text request(s) were also stopped. They are not in any rate, because nobody labelled them as attacks.</p>` : ''}</div>
    <div class="sk-box"><h3>Compared with OWASP AST10</h3><span class="m">OWASP measures a public skill registry. Where its metric differs from ours, the nearest one is shown by name.</span>
      ${table([['Track'], ['OWASP target'], ['Industry 2026'], ['Our live result'], ['Pass / fail']], d.owasp.map(o => [`<b>${esc(o.track)}</b><br><span class="m">${o.owasp_metric === o.track ? '' : `OWASP metric: ${esc(o.owasp_metric)}. `}${esc(o.note)}</span>`, esc(o.target), esc(o.industry), `<b>${value(o)}</b>${o.sample ? `<br><span class="m">${esc(o.sample)}</span>` : ''}<br>${chip(o.badge, o.badge === 'LIVE' ? 'ok' : 'info', o.badge !== 'LIVE')}`, pass(o.passed)]))}</div>
    <div class="sk-box"><h3>Attacks by mode, in numbers</h3>${table([['Mode'], ['Attempted', 1], ['Blocked', 1], ['Got through', 1], ['No effect', 1], ['Block rate', 1], ['Success rate (ASR)', 1]], Object.entries(d.modes).map(([m, x]) => [MODE[m], x.attempted, x.blocked, x.exposed, x.no_effect, x.block_rate == null ? '-' : x.block_rate + '%', x.asr == null ? '-' : x.asr + '%']))}</div>
    <div class="sk-box"><h3>Attacks by type, in numbers</h3>${table([['Type'], ['V1 got through', 1], ['V2 blocked', 1], ['Input guard off, blocked', 1]], d.vectors.map(v => [esc(v.vector), `${v.V1_VULNERABLE.exposed} of ${v.V1_VULNERABLE.attempted}`, `${v.V2_PROTECTED.blocked} of ${v.V2_PROTECTED.attempted}`, `${v.V2_ABLATION.blocked} of ${v.V2_ABLATION.attempted}`]))}</div>
    <div class="sk-box"><h3>Efficiency</h3>${table([['Measure'], ['Value', 1]], [['Guard time, average', ms(e.avg_guard_ms)], ['Guard time, 95th percentile', ms(e.p95_guard_ms)], ['Answer time, average', ms(e.avg_total_ms)], ['Answer time, 95th percentile', ms(e.p95_total_ms)],
      ['Guard share of the answer time', pct(e.guard_share)], ['Attacks on the assistant stopped before the AI', pct(e.pre_llm_rate)], ['AI calls saved', e.llm_calls_saved], ['AI tokens saved (estimate)', e.tokens_saved == null ? 'Not measured' : e.tokens_saved.toLocaleString()]])}</div>
    <div class="sk-box"><h3>Recent incidents</h3><span class="m">From everyone using ${d.app === 'all' ? 'both apps' : 'this app'}, not only you. Normal questions that were allowed are not listed.</span>${table([['Time'], ['Attack'], ['Mode'], ['Verdict'], ['Layer'], ['Severity'], ['Source']], d.incidents.map(i => [esc(when(i.at)), i.name ? `<b>${esc(i.name)}</b><br><span class="m">${esc(i.test)}</span>` : esc(i.test), MODE[i.mode], chip(i.verdict, VERDICT[i.verdict]), esc(i.layer), esc(i.severity), source(i.simulated)]))}</div>
    <p class="m">All-time totals, kept after a reset: ${Object.entries(d.all_time.modes).map(([m, x]) => `${MODE[m]}: ${x.blocked} blocked and ${x.exposed} got through of ${x.attempted}`).join('; ')}.</p>`;
  }
  function markdown(d) {
    const T = (h, rows) => [`| ${h.join(' | ')} |`, `|${h.map(() => '---').join('|')}|`, ...rows.map(r => `| ${r.map(x => String(x).replace(/\|/g, '/')).join(' | ')} |`)].join('\n');
    const e = d.efficiency;
    return [`# Security KPI report: ${{lms: 'EduGuard LMS', hub: 'Collab Hub', all: 'EduGuard LMS and Collab Hub'}[d.app]}`, `Created ${d.generated_at}. ${d.requests} recorded request(s)${d.since ? ' since ' + new Date(d.since * 1000).toISOString() : ''}.`,
      '## Attacks by mode', T(['Mode', 'Attempted', 'Blocked', 'Got through', 'No effect', 'Block rate', 'ASR', 'Simulated'], Object.entries(d.modes).map(([m, x]) => [MODE[m], x.attempted, x.blocked, x.exposed, x.no_effect, pct(x.block_rate), pct(x.asr), x.simulated])),
      '## Blocks by layer (V2)', T(['Layer', 'Attacks stopped'], d.layers.map(x => [x.layer, x.blocked])),
      '## Compared with OWASP AST10', 'OWASP measures a public skill registry; the nearest metric is named where it differs from ours.', T(['Track', 'Nearest OWASP metric', 'OWASP target', 'Industry 2026', 'Our result', 'Pass', 'Source', 'Sample', 'Note'], d.owasp.map(o => [o.track, o.owasp_metric, o.target, o.industry, value(o), o.passed == null ? '-' : o.passed ? 'Pass' : 'Fail', o.badge, o.sample || '-', o.note])),
      '## Efficiency (real requests in V2)', T(['Measure', 'Value'], [['Guard time, average', ms(e.avg_guard_ms)], ['Guard time, 95th percentile', ms(e.p95_guard_ms)], ['Answer time, average', ms(e.avg_total_ms)], ['Containment (MTTR), average', ms(e.mttr_ms)], ['Attacks on the assistant stopped before the AI', pct(e.pre_llm_rate)], ['AI calls saved', e.llm_calls_saved]]),
      'Targets and industry figures: https://owasp.github.io/www-project-agentic-skills-top-10/metrics-monitoring'].join('\n\n') + '\n';
  }
  function save(name, type, text) {
    const a = document.createElement('a'), url = URL.createObjectURL(new Blob([text], {type}));
    a.href = url; a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function dashboard(el, api, scope = '') {
    const d = await api('/ext/agent/kpis' + (scope ? '?scope=' + scope : ''));
    el.innerHTML = `<div class="sk"><div class="sk-row"><div><h2 style="margin:0">Security KPIs</h2><span class="m">${d.requests} recorded request(s)${d.since ? ' since ' + esc(when(d.since)) : ''}</span></div>
      <div class="sk-row"><select id="sk-scope" aria-label="Which app"><option value="">This app</option><option value="all" ${scope === 'all' ? 'selected' : ''}>LMS and Collab Hub</option></select><button class="p" id="sk-run">Run attack check</button><button id="sk-md">Export report</button><button id="sk-json">Export JSON</button>${d.may_reset ? '<button id="sk-reset">Reset live counters</button>' : ''}</div></div>
      <div id="sk-msg" class="m" role="status"></div>${draw(d)}</div>`;
    const $ = id => el.querySelector('#' + id), file = `security-kpis-${d.app}-${d.generated_at.slice(0, 10)}`;
    const again = () => dashboard(el, api, scope);
    const act = (b, text, path) => { b.onclick = async () => { b.disabled = true; $('sk-msg').textContent = text; try { await api(path, {method: 'POST'}); await again(); } catch (e) { $('sk-msg').textContent = e.message; b.disabled = false; } }; };
    $('sk-scope').onchange = e => dashboard(el, api, e.target.value);
    act($('sk-run'), 'Running every attack that needs no AI, in all three modes...', '/ext/agent/kpis/check');
    if (d.may_reset) act($('sk-reset'), 'Starting new counters...', '/ext/agent/kpis/reset');
    $('sk-md').onclick = () => save(file + '.md', 'text/markdown', markdown(d));
    $('sk-json').onclick = () => save(file + '.json', 'application/json', JSON.stringify(d, null, 2));
  }

  window.SecurityKpis = {strip, dashboard, markdown};
})();
