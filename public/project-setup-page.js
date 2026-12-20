// New hire > Project setup (owner, 2026-12-05: every 360 app has the same New hire section on top: Start here, Project
// setup, Feature requests). How Exchange 360 runs on this PC, the update command, and what each part needs. Static: no
// sign-in, no API call. Facts match README.md (Run it on Windows) and docs/setup.md.

// [to do this, PowerShell 7 in the Exchange 360 folder]
export const SETUP_LOCAL = [
  ['Open it', 'http://localhost:8360 (always localhost, not 127.0.0.1, or the browser loses the sign-in cookie)'],
  ['After a merge: pull, rebuild and restart', 'cd $HOME\\exchange-360; git pull; docker compose up --build -d'],
  ['First start (copies .env.example to .env, builds, opens Setup steps)', '.\\Start-Ex360.ps1'],
  ['Watch the log', 'docker compose logs -f exchange-360'],
  ['Stop it', '.\\Stop-Ex360.ps1'],
  ['Run the tests without Docker (Node.js 22)', 'npm test'],
];

// [part, needs]
export const SETUP_NEEDS = [
  ['The container', 'Docker Desktop and Git. It listens on 127.0.0.1 only. The image includes Node.js 22, PowerShell 7 and the ExchangeOnlineManagement module.'],
  ['Your tenant', 'A single-tenant app registration in Entra as a public client, its tenant and client IDs in .env, and admin consent. Setup steps checks each piece live and gives the exact fix.'],
  ['Your own account', 'Ex360 reads with your sign-in and your permissions. License, Roles and Permissions lists the role each feature needs.'],
  ['Learn pages and NextHop samples', 'Nothing: they work signed out.'],
];

export function renderProjectSetup({ el, pageEl }) {
  const table = (head, rows) => el('div', { class: 'table-wrap' }, el('table', {},
    el('thead', {}, el('tr', {}, ...head.map(t => el('th', { scope: 'col', text: t })))),
    el('tbody', {}, ...rows.map(([k, ...rest]) => el('tr', {}, el('th', { scope: 'row', text: k }), ...rest.map(c => el('td', { text: c })))))));
  pageEl.replaceChildren(el('div', { class: 'stack' },
    el('section', { class: 'panel stack' },
      el('h2', { text: 'Run it on this PC' }),
      el('p', { text: 'Exchange 360 runs in the Docker container exchange-360, port 8360. Run these in PowerShell 7 in the Exchange 360 folder.' }),
      table(['To do this', 'Run this'], SETUP_LOCAL)),
    el('section', { class: 'panel stack' },
      el('h2', { text: 'What each part needs' }),
      table(['Part', 'Needs'], SETUP_NEEDS),
      el('p', { class: 'muted' }, 'Every one-off setting is on ', el('a', { href: '#setup', text: 'Setup steps' }), '. The full walk-through is docs/setup.md, and how sign-in works is docs/auth.md.'))));
}
