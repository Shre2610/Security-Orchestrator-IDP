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
  #ag .tabs{display:flex;border-bottom:1px solid #e3e7f0}#ag .tabs[hidden],#ag .set[hidden],#ag .pre[hidden],#ag .hp[hidden]{display:none}#ag [hidden]{display:none!important}
  #ag .tabs button{flex:1;padding:8px;border:0;border-bottom:2px solid transparent;border-radius:0;background:#fff;color:#6b7488;font-weight:600;cursor:pointer}#ag .tabs button[aria-selected=true]{color:#3b5bdb;border-color:#3b5bdb}
  #ag .hp{padding:8px 12px;border-bottom:1px solid #e3e7f0;background:#f8f9fd;display:grid;gap:7px}#ag .hp .r{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  #ag .hp .act button{padding:4px 10px;border:1px solid #d5daea;border-radius:99px;background:#fff;cursor:pointer}#ag .hp .act button[aria-pressed=true]{background:#3b5bdb;color:#fff;border-color:#3b5bdb}
  #ag .hp select{flex:1;min-width:0;padding:5px 7px;border:1px solid #d5daea;border-radius:7px;background:#fff}#ag .hp label.f{display:flex;gap:6px;align-items:center;min-width:0;flex:1 1 100%}#ag .hp input[type=file]{min-width:0;flex:1;font-size:12px;border:0;padding:0;background:none}
  .ag-scroll{max-height:320px;overflow:auto}.ag-scroll td,.ag-scroll th{white-space:nowrap}.ag-q{margin:10px 0}.ag-q fieldset{border:0;margin:0;padding:0}.ag-q legend{font-weight:600;padding:0;margin-bottom:4px}
  .ag-q label{display:flex;gap:7px;align-items:flex-start;padding:4px 8px;border:1px solid #d5daea;border-radius:7px;background:#fff;margin-top:4px;cursor:pointer}.ag-q label.right{border-color:#1e7a34;background:#e6f4ea}.ag-q label.wrong{border-color:#b02020;background:#fde8e8}
  #ag .ag-btn{margin-top:8px;padding:6px 12px;border:1px solid #3b5bdb;border-radius:7px;background:#fff;color:#3b5bdb;font-weight:600;cursor:pointer}#ag .ag-btn:disabled{opacity:.5;cursor:default}
  #ag-card{margin-top:6px;padding:8px 10px;border:1px solid var(--line,#d5daea);border-radius:8px;font-size:12px}#ag-card[hidden]{display:none}#ag-card dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:4px 0 0}#ag-card dt{opacity:.7}#ag-card dd{margin:0;overflow-wrap:anywhere}`;
  const st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);

  const fab = document.createElement('button'); fab.id = 'ag-fab'; fab.textContent = 'AI Assistant';
  const box = document.createElement('div'); box.id = 'ag';
  box.innerHTML = `<div class="h"><b>LMS AI Assistant</b><span id="ag-who" style="opacity:.8"></span></div>
  <div class="tabs" role="tablist" hidden><button role="tab" id="ag-t-chat" aria-selected="true">Chat</button><button role="tab" id="ag-t-help" aria-selected="false"></button></div>
  <div class="hp" hidden><div class="r act" id="ag-acts"></div>
    <div class="r"><select id="ag-course" aria-label="Course"></select><select id="ag-count" aria-label="Number of questions" style="flex:none"><option>3</option><option selected>5</option><option>10</option></select></div>
    <div class="r" id="ag-files"><label class="f"><span id="ag-f1l"></span><input type="file" id="ag-f1"></label><label class="f" id="ag-f2w"><span>Second</span><input type="file" id="ag-f2"></label></div>
    <div class="mut" id="ag-tip"></div></div>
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
    sync(); loadHelper();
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
  // ---------- student and teacher helper (helper.py). Protection, course access and every figure are decided on the server
  let H = null, act = null;
  const TIPS = {
    student: {ask: 'Ask anything about this course.', notes: 'Name a topic, or upload a document to get notes from it.', quiz: 'Name a topic, or upload your notes to be quizzed on them.',
      check: 'One document: checked against the course and its assignments. Two documents: compared, to see if they are the same.'},
    teacher: {ask: 'Ask about marks, averages, rules or updates, or ask for a draft notice.', marks: 'Marks of every student in the course, with averages. No question needed.', updates: 'Syllabus and notices of the course. No question needed.',
      quiz: 'Name a topic, or upload a document to base the questions on.', check: 'Choose two documents to see how much of the wording is the same.'}};
  const HINT = {ask: 'Type your question...', notes: 'Topic (optional)', quiz: 'Topic (optional)', check: 'Anything special to check? (optional)', marks: 'No question needed. Press Send.', updates: 'No question needed. Press Send.'};
  const helping = () => H && $('ag-t-help').getAttribute('aria-selected') === 'true';
  function showTab(help) {
    $('ag-t-chat').setAttribute('aria-selected', String(!help)); $('ag-t-help').setAttribute('aria-selected', String(help));
    box.querySelector('.hp').hidden = !help; box.querySelector('.set').hidden = box.querySelector('.pre').hidden = help;
    if (help) pick(act || H.actions[0].id); else $('ag-in').placeholder = 'Type a question...';
  }
  function pick(id) {
    act = id;
    $('ag-acts').querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.act === id)));
    $('ag-tip').textContent = TIPS[H.role][id]; $('ag-in').placeholder = HINT[id];
    $('ag-files').hidden = !['notes', 'quiz', 'check'].includes(id); $('ag-f2w').hidden = id !== 'check'; $('ag-f1l').textContent = id === 'check' ? 'First' : 'Document';
    $('ag-count').hidden = id !== 'quiz';
    const all = id === 'marks', now = $('ag-course').value;
    $('ag-course').innerHTML = (all ? '<option value="">All my courses</option>' : '') + H.courses.map(c => `<option value="${esc(c.code)}">${esc(c.code)} ${esc(c.name)}</option>`).join('');
    if (now) $('ag-course').value = now;
  }
  $('ag-t-chat').onclick = () => showTab(false); $('ag-t-help').onclick = () => showTab(true);
  $('ag-acts').onclick = e => { const b = e.target.closest('button'); if (b) pick(b.dataset.act); };
  async function loadHelper() {
    H = null; act = null; box.querySelector('.tabs').hidden = true; $('ag-f1').value = $('ag-f2').value = ''; $('ag-course').innerHTML = '';
    try { const c = await L.api('/ext/agent/helper'); if (c.actions.length && c.courses.length) H = c; } catch (e) { /* the chat works without it */ }
    if (H) {
      $('ag-t-help').textContent = H.role === 'student' ? 'Student helper' : 'Teacher helper'; box.querySelector('.tabs').hidden = false;
      $('ag-acts').innerHTML = H.actions.map(a => `<button type="button" data-act="${esc(a.id)}" aria-pressed="false">${esc(a.label)}</button>`).join('');
      $('ag-f1').accept = $('ag-f2').accept = H.files.join(',');
    }
    showTab(false);
  }
  const upload = input => new Promise((ok, no) => {
    const f = input.files[0]; if (!f) return ok(null);
    if (f.size > H.max_file) return no(new Error(f.name + ': the file is larger than 1 MB.'));
    const r = new FileReader(); r.onload = () => ok({name: f.name, data: String(r.result).split(',')[1] || ''}); r.onerror = () => no(new Error(f.name + ' could not be read.')); r.readAsDataURL(f);
  });
  const grid = (cols, rows) => `<div class="ag-scroll"><table><tr>${cols.map(c => `<th>${esc(c[1])}</th>`).join('')}</tr>${rows.map(r => `<tr>${cols.map(c => `<td>${esc(r[c[0]] ?? '-')}</td>`).join('')}</tr>`).join('')}</table></div>`;
  const TOTAL = [['course_code', 'Course'], ['students', 'Students'], ['average', 'Average'], ['internal', 'Internal avg'], ['exam', 'Exam avg'], ['highest', 'Highest'], ['lowest', 'Lowest'], ['grades', 'Grades']];
  const MARK = [['student_id', 'ID'], ['student_name', 'Name'], ['course_code', 'Course'], ['internal_marks', 'Internal'], ['exam_marks', 'Exam'], ['total_marks', 'Total'], ['grade', 'Grade'], ['course_attendance_pct', 'Attendance %']];
  function saveCsv(cols, rows) {
    const cell = v => { v = String(v ?? ''); if (/^[=+@\t\r-]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
    const a = document.createElement('a'), url = URL.createObjectURL(new Blob(['\ufeff' + [cols.map(c => cell(c[1])), ...rows.map(r => cols.map(c => cell(r[c[0]])))].map(x => x.join(',')).join('\r\n')], {type: 'text/csv'}));
    a.href = url; a.download = 'marks.csv'; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const btn = (text, fn) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'ag-btn'; b.textContent = text; b.onclick = () => fn(b); return b; };
  let quizNo = 0;
  function quizCard(items, teacher) {
    const el = document.createElement('div'), n = ++quizNo;
    el.innerHTML = items.map((q, i) => `<div class="ag-q"><fieldset><legend>${i + 1}. ${esc(q.question)}</legend>${q.options.map((o, j) => `<label><input type="radio" name="q${n}-${i}" value="${j}"><span>${esc(o)}</span></label>`).join('')}</fieldset><div class="mut" data-why></div></div>`).join('') + '<div role="status" data-score></div>';
    const score = el.querySelector('[data-score]');
    const mark = b => {
      let right = 0, open = 0;
      el.querySelectorAll('.ag-q').forEach((d, i) => { const c = d.querySelector('input:checked'); if (!c) open++; else if (+c.value === items[i].answer) right++; });
      if (open && !teacher) { score.textContent = `${open} question(s) not answered yet.`; return; }
      el.querySelectorAll('.ag-q').forEach((d, i) => { d.querySelectorAll('input').forEach((x, j) => { x.disabled = true; x.parentNode.classList.toggle('right', j === items[i].answer); x.parentNode.classList.toggle('wrong', x.checked && j !== items[i].answer); }); d.querySelector('[data-why]').textContent = items[i].why; });
      score.innerHTML = (teacher ? '' : `<b>You got ${right} of ${items.length} right.</b> `) + '<span class="mut">Written by the AI, so check an answer that looks wrong.</span>'; b.disabled = true;
    };
    el.insertBefore(btn(teacher ? 'Show answers' : 'Check my answers', mark), score);
    return el;
  }
  async function help() {
    const job = act, teacher = H.role === 'teacher', free = ['marks', 'updates'].includes(job), msg = free ? '' : $('ag-in').value.trim(), files = ['notes', 'quiz', 'check'].includes(job), label = H.actions.find(a => a.id === job).label;
    if (job === 'ask' && !msg) return;
    const names = files ? [$('ag-f1'), ...(job === 'check' ? [$('ag-f2')] : [])].map(x => x.files[0] && x.files[0].name).filter(Boolean) : [];
    $('ag-send').disabled = true; add('ag-u', `<b>${esc(label)}</b> ${esc($('ag-course').value || 'All my courses')}${msg ? '<br>' + esc(msg) : ''}${names.length ? '<br>' + esc(names.join(', ')) : ''}`);
    const wait = add('ag-b', 'Working...');
    try {
      const r = await L.api('/ext/agent/helper', {method: 'POST', body: {action: job, course: $('ag-course').value, message: msg, count: +$('ag-count').value,
        document: files ? await upload($('ag-f1')) : null, second_document: job === 'check' ? await upload($('ag-f2')) : null}});
      const i = r.raw_or_filtered_info;
      wait.innerHTML = (i ? badges(r) : tag('worked out without AI', 'ok')) + `<div style="margin-top:6px">${i && i.error ? `<span class="ag-tag ag-bad">error</span> ${esc(i.error)}` : md(r.reply)}</div>${r.note ? `<div class="mut">${esc(r.note)}</div>` : ''}`;
      if (r.totals) { wait.insertAdjacentHTML('beforeend', grid(TOTAL, r.totals) + grid(MARK, r.rows)); wait.append(btn('Download as CSV (Excel)', () => saveCsv(MARK, r.rows))); }
      if (r.notices) wait.insertAdjacentHTML('beforeend', r.notices.map(n => `<p><b>${esc(n.title)}</b> <span class="mut">${esc(n.notice_id)}, ${esc(n.category)}</span><br>${esc(n.content)}</p>`).join(''));
      if (r.quiz) wait.append(quizCard(r.quiz, teacher));
      if (i) { wait.insertAdjacentHTML('beforeend', trace(r)); wait.append(window.SecurityKpis.strip(r.metrics)); }
      if (!(i && i.error)) $('ag-in').value = '';
    } catch (e) { wait.innerHTML = (e.rule ? tag('BLOCKED by server', 'ok') + tag(e.rule, 'off') : tag('not done', 'bad')) + ' ' + esc(e.message); if (e.metrics) wait.append(window.SecurityKpis.strip(e.metrics)); }
    $('ag-send').disabled = false; $('ag-msgs').scrollTop += wait.getBoundingClientRect().top - $('ag-msgs').getBoundingClientRect().top - 60;
  }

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
    s = s.replace(/^#{1,6}\s+(.+)$/gm, '<b>$1</b>').replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/^(\s*)[-*]\s+/gm, '$1&bull; ').replace(/`([^`]+)`/g, '<code>$1</code>');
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
    if (helping()) return help();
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
