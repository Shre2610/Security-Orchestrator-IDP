const m = document.getElementById('m'), el = (t, x) => Object.assign(document.createElement(t), {textContent: x});
function enter(p) {
  m.replaceChildren(el('h1', 'Hello, ' + p.name), el('p', `You are signed in as ${p.role} ${p.id}. Use the button at the bottom right to ask about marks, modules, staff or announcements.`));
  if (p.role === 'principal') { const a = el('a', 'Open the agent KPIs'); a.href = 'kpis#' + p.token; a.target = '_blank'; m.append(a); }
  const back = el('p', ''), b = el('button', 'Sign in as someone else'); b.onclick = () => location.reload(); back.append(b); m.append(back);
  const s = document.createElement('script'); s.src = 'widget.js'; s.dataset.token = p.token; document.body.append(s);
}
fetch('demo/people').then(r => r.json()).then(people => {
  const ul = document.createElement('ul');
  for (const p of people) { const li = document.createElement('li'), d = el('div', p.name + ' '), b = el('button', 'Sign in'); d.append(el('small', `${p.role} ${p.id}`)); b.onclick = () => enter(p); li.append(d, b); ul.append(li); }
  m.replaceChildren(el('h1', 'Riverside College'), el('p', 'A demo LMS with invented people. Choose who to sign in as.'), ul);
});
