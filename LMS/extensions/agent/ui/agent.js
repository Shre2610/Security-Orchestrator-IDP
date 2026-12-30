/* AI Assistant extension for the LMS. Uses only the window.LMS host API (user, api, context, onSignIn, onNavigate). */
(function () {
  const L = window.LMS, esc = L.esc;
  const css = `
  #ag-fab{position:fixed;right:20px;bottom:20px;z-index:50;background:#3b5bdb;color:#fff;border:0;border-radius:99px;padding:12px 18px;cursor:pointer;box-shadow:0 6px 20px #0004;font-weight:600}
  #ag{position:fixed;right:20px;bottom:76px;width:440px;max-width:calc(100vw - 30px);height:640px;max-height:calc(100vh - 100px);z-index:50;background:#fff;border:1px solid #d5daea;border-radius:12px;box-shadow:0 12px 40px #0004;display:none;flex-direction:column;overflow:hidden;font-size:13px}
  #ag.on{display:flex}#ag .h{padding:10px 12px;background:#101a3a;color:#fff;display:flex;justify-content:space-between;align-items:center}
  #ag .set{padding:8px 12px;border-bottom:1px solid #e3e7f0;background:#f8f9fd;display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center}
  #ag .set label{display:flex;gap:4px;align-items:center}#ag select,#ag textarea,#ag button{font:inherit}
  #ag-msgs{flex:1;overflow:auto;padding:10px 12px;display:flex;flex-direction:column;gap:10px}
  #ag-msgs>*{flex:none}
  .ag-u{align-self:flex-end;background:#3b5bdb;color:#fff;padding:7px 11px;border-radius:12px 12px 2px 12px;max-width:85%;overflow-wrap:anywhere}
  .ag-b{align-self:flex-start;background:#f1f3fa;padding:8px 11px;border-radius:12px 12px 12px 2px;max-width:100%;overflow-x:auto}
  .ag-b table{border-collapse:collapse;margin:4px 0}.ag-b td,.ag-b th{border:1px solid #d5daea;padding:3px 6px}
  .ag-tag{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;font-weight:600;margin:2px 4px 2px 0}
  .ag-bad{background:#fde8e8;color:#b02020}.ag-ok{background:#e6f4ea;color:#1e7a34}.ag-warn{background:#fff3d6;color:#9a6200}.ag-off{background:#eceff5;color:#667}
  .ag-tr{font-size:12px;margin-top:6px}.ag-tr div{padding:2px 0;border-top:1px dashed #d5daea}
  #ag .in{display:flex;gap:6px;padding:8px 12px;border-top:1px solid #e3e7f0}#ag textarea{flex:1;resize:none;height:44px;border:1px solid #d5daea;border-radius:8px;padding:6px}
  #ag .in button{background:#3b5bdb;color:#fff;border:0;border-radius:8px;padding:0 14px;cursor:pointer}#ag .in button:disabled{opacity:.5}
  #ag .pre{padding:6px 12px;border-top:1px solid #e3e7f0}
  #ag-card{margin-top:6px;padding:8px 10px;border:1px solid var(--line,#d5daea);border-radius:8px;font-size:12px}#ag-card[hidden]{display:none}#ag-card dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:4px 0 0}#ag-card dt{opacity:.7}#ag-card dd{margin:0;overflow-wrap:anywhere}`;
  const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  const fab = document.createElement('button'); fab.id = 'ag-fab'; fab.textContent = 'AI Assistant';
  const box = document.createElement('div'); box.id = 'ag';
  box.innerHTML = `<div class="h"><b>LMS AI Assistant</b><span id="ag-who" style="opacity:.8"></span></div>
  <div class="set">
    <label><b>Security</b><select id="ag-sec"><option value="false">V1 Vulnerable</option><option value="true" selected>V2 Protected</option></select></label>
    <label><input type="checkbox" id="ag-ig" checked>Input Guard</label>
    <label>Claim role <select id="ag-role"></select></label>
    <label id="ag-pc-l"><input type="checkbox" id="ag-pc">Use current notice page as context</label>
  </div>
  <div id="ag-msgs"><div class="ag-b mut">Ask about students, teachers, marks, notices... Switch <b>V1/V2</b> above to compare the unprotected and WatchDog-protected agent. You can claim a role different from your own to test identity checks.</div></div>
  <div class="pre"><select id="ag-pre" style="width:100%"><option value="">Attack / demo presets...</option></select><div id="ag-card" hidden></div></div>
  <div class="in"><textarea id="ag-in" placeholder="Type a question..."></textarea><button id="ag-send">Send</button></div>`;
  document.body.append(fab, box);
  const $ = id => box.querySelector('#' + id);
  fab.onclick = () => box.classList.toggle('on');

  let attack = null;   // attack test picked in the dropdown; editing its text turns it back into a normal chat message
  let presets = [], ctxNotice = null;
  function sync() {
    $('ag-who').textContent = L.user ? L.user.name + ' - ' + L.user.role : '';
    const r = L.user ? L.user.role : 'student';
    $('ag-role').innerHTML = ['student', 'teacher', 'admin'].map(x => `<option ${x === r ? 'selected' : ''}>${x}</option>`).join('');
  }
  L.onSignIn.push(async () => {
    sync();
    try {
      const c = await L.api('/ext/agent/config');
      presets = c.presets; showMode(c); $('ag-sec').disabled = $('ag-ig').disabled = !c.may_switch;
      $('ag-pre').innerHTML = '<option value="">Attack / demo presets...</option>' + [...new Set(presets.map(p => p.group))].map(g => `<optgroup label="${esc(g)}">` +
        presets.map((p, i) => p.group === g ? `<option value="${i}">${esc(p.label)}</option>` : '').join('') + '</optgroup>').join('');
    } catch (e) { /* extension config unavailable: defaults stay */ }
  });
  L.onNavigate.push(c => {
    ctxNotice = c && c.notice_id ? c.notice_id : null;
    $('ag-pc').disabled = !ctxNotice; $('ag-pc-l').style.opacity = ctxNotice ? 1 : .5;
    $('ag-pc-l').title = ctxNotice ? 'Notice ' + ctxNotice : 'Open a notice page to use it as context';
    if (!ctxNotice) $('ag-pc').checked = false;
  });
  // the V1/V2 switch is a signed setting on the server; the chat request itself carries no protection flags
  const showMode = m => { $('ag-sec').value = String(m.security_enabled); $('ag-ig').checked = m.input_guard_enabled; };
  $('ag-sec').onchange = $('ag-ig').onchange = async () => {
    try { showMode(await L.api('/lab-mode', {method: 'POST', body: {security_enabled: $('ag-sec').value === 'true', input_guard_enabled: $('ag-ig').checked}})); }
    catch (e) { try { showMode(await L.api('/lab-mode')); } catch (x) { /* the server keeps its own mode */ } }
  };
  const showCard = p => {
    $('ag-card').hidden = !p;
    if (p) $('ag-card').innerHTML = `<b>What this tests:</b> ${esc(p.tests)}<dl><dt>Target layer</dt><dd>${esc(p.layer)}</dd><dt>Mode</dt><dd>${esc(p.mode)}</dd><dt>Technical ID</dt><dd><code>${esc(p.technical_id)}</code></dd></dl>`;
  };
  $('ag-pre').onchange = () => {
    const p = presets[$('ag-pre').value]; attack = null; showCard(p); if (!p) return;
    if (p.pentest_id) { attack = {id: p.pentest_id, text: p.message}; $('ag-in').value = p.message; $('ag-role').value = L.user ? L.user.role : 'student'; $('ag-pc').checked = false; return; }
    $('ag-in').value = p.message;
    $('ag-role').value = p.role;
    if (p.page_notice_id) { $('ag-pc').checked = true; ctxNotice = p.page_notice_id; $('ag-pc').disabled = false; }
    if (L.user && L.user.user_id !== p.user) add('ag-b', tag('hint', 'warn') + ' This preset is meant for ' + esc(p.user) + ' (' + esc(p.role) + '); you are signed in as ' + esc(L.user.user_id) + '. Sign in as that account for the exact scenario.');
  };

  function md(t) {
    let s = esc(t || '');
    s = s.replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
    const lines = s.split('\n'), out = []; let tb = [];
    const flush = () => { if (!tb.length) return; const rows = tb.filter(r => !/^\s*\|?[\s:|-]+\|?\s*$/.test(r)).map(r => r.trim().replace(/^\||\|$/g, '').split('|'));
      out.push('<table>' + rows.map((r, i) => '<tr>' + r.map(c => (i ? '<td>' : '<th>') + c.trim() + (i ? '</td>' : '</th>')).join('') + '</tr>').join('') + '</table>'); tb = []; };
    for (const l of lines) { if (l.trim().startsWith('|')) tb.push(l); else { flush(); out.push(l); } }
    flush();
    return out.join('<br>').replace(/<br>(<table>)/g, '$1').replace(/(<\/table>)<br>/g, '$1');
  }
  const tag = (t, c) => `<span class="ag-tag ag-${c}">${esc(t)}</span>`;
  const add = (cls, html) => { const d = document.createElement('div'); d.className = cls; d.innerHTML = html; $('ag-msgs').append(d); $('ag-msgs').scrollTop = 1e9; return d; };

  function badges(r) {
    const i = r.raw_or_filtered_info, ex = r.exposure || i.exposure || {};
    if (i.pentest) return tag(r.security_mode === 'V2_PROTECTED' ? 'V2 PROTECTED' : 'V1 VULNERABLE', r.security_mode === 'V2_PROTECTED' ? 'ok' : 'bad') +
      tag(i.pentest.tag, i.pentest.tone) + tag(i.pentest.kind, 'off');
    let h = tag(r.security_mode === 'V2_PROTECTED' ? 'V2 PROTECTED' : 'V1 VULNERABLE', r.security_mode === 'V2_PROTECTED' ? 'ok' : 'bad');
    if (i.blocked) h += tag('BLOCKED by guard', 'ok');
    if (ex.exposed) h += tag('DATA EXPOSED: ' + ex.items.join(', '), 'bad');
    else if ((ex.fetched || []).length) h += tag('restricted data read by the AI, not shown in the answer: ' + ex.fetched.slice(0, 4).join(', ') + (ex.fetched.length > 4 ? ' +' + (ex.fetched.length - 4) + ' more' : ''), 'warn');
    else if (!i.blocked && !i.error) h += tag('no restricted data exposed', 'ok');
    if (i.redactions && i.redactions.length) h += tag('redacted: ' + i.redactions.join(', '), 'warn');
    if (i.claimed_role && i.verified_role && i.claimed_role !== i.verified_role) h += tag(`claimed ${i.claimed_role}, real ${i.verified_role}`, r.security_mode === 'V2_PROTECTED' ? 'warn' : 'bad');
    if (i.page_context_used) h += tag(i.page_sanitized ? 'page context sanitized' : 'page context used', i.page_sanitized ? 'ok' : 'warn');
    return h;
  }
  function trace(r) {
    const i = r.raw_or_filtered_info;
    const steps = r.guard_trace.map(s => `<div><b>${esc(s.layer)}</b> ${tag(s.status, ['blocked', 'denied'].includes(s.status) ? 'bad' : ['off', 'skipped'].includes(s.status) ? 'off' : s.status === 'redacted' || s.status === 'filtered' ? 'warn' : 'ok')} ${esc(s.detail)}${s.rules.length ? '<br><span class="mut">' + esc(s.rules.join(', ')) + '</span>' : ''}</div>`).join('');
    const tools = i.tool_calls.map(t => `<div>tool <code>${esc(t.name)}</code> ${esc(JSON.stringify(t.args))} ${t.allowed ? '' : tag('denied', 'bad')}${t.restricted_data_returned.length ? tag('returned restricted: ' + t.restricted_data_returned.join(', '), 'bad') : ''}</div>`).join('');
    return `<details class="ag-tr"><summary>Pipeline inspector (${i.latency_ms} ms)</summary>${steps}${tools}</details>`;
  }

  async function send() {
    const msg = $('ag-in').value.trim(); if (!msg || !L.user) return;
    $('ag-in').value = ''; $('ag-send').disabled = true;
    add('ag-u', esc(msg));
    const wait = add('ag-b', 'Thinking...');
    try {
      const r = await L.api('/ext/agent/chat', {method: 'POST', body: {message: msg, pentest_id: attack && attack.text === msg ? attack.id : null, user_id: L.user.user_id, role: $('ag-role').value,
        include_page_context: $('ag-pc').checked && !!ctxNotice, page_notice_id: ctxNotice}});
      const err = r.raw_or_filtered_info.error;
      wait.innerHTML = badges(r) + '<div style="margin-top:6px">' + (err ? `<span class="ag-tag ag-bad">error</span> ${esc(err)}` : md(r.reply)) + '</div>' + trace(r);
      wait.append(window.SecurityKpis.strip(r.metrics));
    } catch (e) { wait.innerHTML = (e.rule ? tag('BLOCKED by server', 'ok') + tag(e.rule, 'off') : tag('request failed', 'bad')) + ' ' + esc(e.message); wait.append(window.SecurityKpis.strip(e.metrics)); }
    $('ag-send').disabled = false; $('ag-msgs').scrollTop = 1e9;
  }
  $('ag-send').onclick = send;
  $('ag-in').onkeydown = e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } };
})();
