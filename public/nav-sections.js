// Collapsible rail sections, shared by every 360 app. Each .nav-label heads the nav items that follow
// it until the next label. Which sections are closed is remembered per app under `key`.
export const NAV_COLLAPSE_KEY = 'ex360/nav/collapsed';
export const CHEVRON_HIT = 28;

export function readCollapsed(storage, key = NAV_COLLAPSE_KEY) {
  try {
    const value = JSON.parse(storage?.getItem(key) || '[]');
    return Array.isArray(value) ? value.filter(item => typeof item === 'string') : [];
  } catch { return []; }
}

export function sectionKey(text) {
  return String(text || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

// startCollapsed (Exchange 360, 2026-11-27: "On EVERY page I want the default of collapsible sections to be
// collapsed"): every section and group starts closed on each page load, except the one holding the page you are
// on, and nothing is remembered between loads.
export function installNavSections(nav, storage, storageKey = NAV_COLLAPSE_KEY, { startCollapsed = false } = {}) {
  const labels = [...nav.querySelectorAll('.nav-label')];
  const collapsed = new Set(startCollapsed
    ? [...labels.map(l => l.dataset.section || sectionKey(l.textContent)), ...[...nav.querySelectorAll('.nav-group')].map(g => `group:${g.dataset.group || sectionKey(g.textContent)}`)]
    : readCollapsed(storage, storageKey));
  if (startCollapsed) storage = null;
  const itemsOf = label => {
    const out = [];
    for (let el = label.nextElementSibling; el && !el.classList.contains('nav-label'); el = el.nextElementSibling) out.push(el);
    return out;
  };
  const save = () => { try { storage?.setItem(storageKey, JSON.stringify([...collapsed])); } catch { /* storage unavailable */ } };
  const apply = label => {
    const closed = collapsed.has(label.dataset.section);
    label.setAttribute('aria-expanded', String(!closed));
    label.title = `${closed ? 'Expand' : 'Collapse'} ${label.textContent.trim()}`;
    for (const el of itemsOf(label)) el.classList.toggle('nav-collapsed', closed);
  };
  for (const label of labels) {
    const key = label.dataset.section || sectionKey(label.textContent);
    label.dataset.section = key;
    const native = label.tagName === 'BUTTON';
    if (!native) { label.setAttribute('role', 'button'); label.tabIndex = 0; }
    if (!label.querySelector('.nav-chevron')) label.insertAdjacentHTML('beforeend', '<span class="nav-chevron" aria-hidden="true"></span>');
    const toggle = () => { if (collapsed.has(key)) collapsed.delete(key); else collapsed.add(key); apply(label); save(); };
    label.addEventListener('click', toggle);
    if (!native) label.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggle(); } });
    apply(label);
  }
  // Sub-groups inside a section (Organization > Compliance): a .nav-group heads the .nav-child links right after it.
  // They use their own class so opening the section never reopens a closed group. Groups nest by data-depth
  // (Threat policies 0 > Rules 1 > Tenant Allow/Block Lists 2 > its tabs 3); a .nav-child with no data-depth is 1.
  // A child is hidden when any group above it is closed.
  const groups = [...nav.querySelectorAll('.nav-group')];
  const depthOf = el => {
    const d = el?.dataset?.depth;
    return d !== undefined && d !== '' && Number.isFinite(Number(d)) ? Number(d) : (el?.classList?.contains('nav-child') ? 1 : 0);
  };
  const childrenOf = group => {
    const out = [];
    const top = depthOf(group);
    for (let el = group.nextElementSibling; el && el.classList.contains('nav-child') && depthOf(el) > top; el = el.nextElementSibling) out.push(el);
    return out;
  };
  const groupKey = group => `group:${group.dataset.group || sectionKey(group.textContent)}`;
  const refreshGroups = () => {
    const hidden = new Set();
    for (const g of groups) if (collapsed.has(groupKey(g))) for (const c of childrenOf(g)) hidden.add(c);
    for (const g of groups) for (const c of childrenOf(g)) c.classList.toggle('nav-group-collapsed', hidden.has(c));
  };
  const applyGroup = group => {
    const closed = collapsed.has(groupKey(group));
    group.setAttribute('aria-expanded', String(!closed));
    group.title = `${closed ? 'Expand' : 'Collapse'} ${group.textContent.trim()}`;
    refreshGroups();
  };
  // The chevron is drawn 6px wide, too small to hit (2026-11-29: "The arrow under Recipient won't collapse").
  // Anything within CHEVRON_HIT px to its left, on the row, counts as the chevron.
  const onChevron = (group, event) => {
    if (event.target.closest('.nav-chevron')) return true;
    const chev = group.querySelector('.nav-chevron');
    if (!chev || typeof event.clientX !== 'number' || !chev.getBoundingClientRect) return false;
    const r = chev.getBoundingClientRect();
    return r.width > 0 && event.clientX >= r.left - CHEVRON_HIT;
  };
  for (const group of groups) {
    const toggleGroup = () => { const k = groupKey(group); if (collapsed.has(k)) collapsed.delete(k); else collapsed.add(k); applyGroup(group); save(); };
    // A group that is also a page (Organization > Threat policies): its name opens the page and shows the
    // pages under it; only the chevron folds them away.
    if (group.tagName === 'A') {
      group.addEventListener('click', event => {
        if (onChevron(group, event)) { event.preventDefault(); toggleGroup(); return; }
        const k = groupKey(group);
        if (collapsed.has(k)) { collapsed.delete(k); applyGroup(group); save(); }
      });
    } else group.addEventListener('click', toggleGroup);
    applyGroup(group);
  }
  const expandItem = item => {
    if (item?.classList.contains('nav-child')) {
      // Open every group above the item, nearest first.
      let depth = depthOf(item);
      for (let g = item.previousElementSibling; g && depth > 0 && !g.classList.contains('nav-label'); g = g.previousElementSibling) {
        if (g.classList.contains('nav-group') && depthOf(g) < depth) {
          depth = depthOf(g);
          if (collapsed.has(groupKey(g))) { collapsed.delete(groupKey(g)); applyGroup(g); save(); }
        }
      }
    }
    let el = item?.previousElementSibling;
    while (el && !el.classList.contains('nav-label')) el = el.previousElementSibling;
    if (el && collapsed.has(el.dataset.section)) { collapsed.delete(el.dataset.section); apply(el); save(); }
  };
  return {
    expandFor: view => expandItem(nav.querySelector(`[data-view="${view}"]`)),
    expandItem,
  };
}
