/* WatchDog Agent chat box. Add to any LMS page, after sign-in:
 *   <script src="https://agent.example.edu/widget.js" data-token="PASS SIGNED BY THE LMS" data-page-kind="courses" data-page-id="BIO1"></script>
 * data-page-kind and data-page-id are optional; they let people ask about the page they are viewing. */
(function () {
  // The agent server is this script's own folder, so it works whether hosted at the site root or under a path prefix (e.g. /watchdog).
  const me = document.currentScript, server = new URL('.', me.src).href.replace(/\/$/, ''), set = me.dataset;
  const chat = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2) + Date.now());
  const host = document.createElement('div'), root = host.attachShadow({mode: 'open'});   // shadow root: LMS styles and ours cannot clash
  root.innerHTML = `<style>
    :host{all:initial}*{box-sizing:border-box;font-family:system-ui,sans-serif}
    .open{position:fixed;right:20px;bottom:20px;z-index:2147483000;padding:12px 18px;border:0;border-radius:99px;background:#1d4ed8;color:#fff;font-size:15px;font-weight:600;cursor:pointer;box-shadow:0 4px 14px #0004}
    .box{position:fixed;right:20px;bottom:76px;z-index:2147483000;width:400px;max-width:calc(100vw - 24px);height:560px;max-height:calc(100vh - 100px);display:none;flex-direction:column;background:#fff;color:#1b2330;border:1px solid #cfd6e2;border-radius:12px;box-shadow:0 10px 34px #0003;font-size:14px;line-height:1.45;overflow:hidden}
    .box.on{display:flex}.top{padding:11px 14px;font-weight:600;border-bottom:1px solid #e1e6ee}
    .log{flex:1;overflow:auto;padding:12px;display:flex;flex-direction:column;gap:9px}
    .m{max-width:92%;padding:8px 11px;border-radius:10px;overflow-wrap:anywhere;overflow-x:auto;flex:none}
    .q{align-self:flex-end;background:#1d4ed8;color:#fff}.a{align-self:flex-start;background:#eef1f6}.bad{background:#fdecea;color:#8c1d18}
    table{border-collapse:collapse;margin:5px 0;font-size:13px}td,th{border:1px solid #cfd6e2;padding:3px 7px;text-align:left}
    form{display:flex;gap:7px;padding:10px;border-top:1px solid #e1e6ee}input{flex:1;min-width:0;padding:9px;border:1px solid #aab4c3;border-radius:8px;font-size:14px;background:#fff;color:inherit}
    form button{padding:0 15px;border:0;border-radius:8px;background:#1d4ed8;color:#fff;font-weight:600;cursor:pointer}button:disabled{opacity:.5}
    :focus-visible{outline:3px solid #93b4ff;outline-offset:1px}</style>
    <button class="open" aria-expanded="false">Ask the assistant</button>
    <section class="box" aria-label="LMS assistant"><div class="top">LMS assistant</div>
      <div class="log" aria-live="polite"><div class="m a">Ask about your courses, marks, notices or anything else in this LMS.</div></div>
      <form><input maxlength="2000" aria-label="Your question" placeholder="Type a question"><button>Send</button></form></section>`;
  const $ = s => root.querySelector(s), log = $('.log'), input = $('input'), send = $('form button');
  const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
  const inline = s => esc(s).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
  function format(text) {                       // everything is escaped first; only bold, code and tables are turned into HTML
    let html = '', rows = [];
    const flush = () => {
      const r = rows.filter(x => !/^[\s|:-]+$/.test(x)).map(x => x.trim().replace(/^\||\|$/g, '').split('|'));
      if (r.length) html += '<table>' + r.map((c, i) => '<tr>' + c.map(x => i ? `<td>${inline(x.trim())}</td>` : `<th>${inline(x.trim())}</th>`).join('') + '</tr>').join('') + '</table>';
      rows = [];
    };
    for (const line of text.split('\n')) line.trim().startsWith('|') ? rows.push(line) : (flush(), html += line.trim() ? inline(line.replace(/^#+\s*/, '')) + '<br>' : '');
    flush();
    return html;
  }
  const add = (cls, html) => { const d = document.createElement('div'); d.className = 'm ' + cls; d.innerHTML = html; log.append(d); log.scrollTop = 1e9; return d; };
  $('.open').onclick = () => { const on = $('.box').classList.toggle('on'); $('.open').setAttribute('aria-expanded', on); $('.open').textContent = on ? 'Close' : 'Ask the assistant'; if (on) input.focus(); };
  $('form').onsubmit = async e => {
    e.preventDefault();
    const message = input.value.trim();
    if (!message || send.disabled) return;
    input.value = ''; send.disabled = true; add('q', esc(message));
    const wait = add('a', 'Looking it up...');
    try {
      const page = set.pageKind && set.pageId ? {kind: set.pageKind, id: set.pageId} : null;
      const r = await fetch(server + '/api/chat', {method: 'POST', headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + (set.token || '')}, body: JSON.stringify({message, chat_id: chat, page})});
      const d = await r.json();
      if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The question could not be sent.');
      wait.innerHTML = format(d.reply || 'No answer was given. Please ask again.');
      if (d.status === 'error') wait.classList.add('bad');
    } catch (err) { wait.textContent = err instanceof TypeError ? 'The assistant cannot be reached right now.' : err.message; wait.classList.add('bad'); }
    send.disabled = false; log.scrollTop = 1e9; input.focus();
  };
  const show = () => document.body.append(host);
  document.body ? show() : addEventListener('DOMContentLoaded', show);
})();
