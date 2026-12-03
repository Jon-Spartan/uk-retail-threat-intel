try {
  document.documentElement.dataset.theme = localStorage.getItem('retail_signal_theme') === 'dark' ? 'dark' : 'light';
} catch {
  document.documentElement.dataset.theme = 'light';
}

const upstream = new URL('./data/', import.meta.url);
const followupStorage = 'uk-retail-signal-followups-v1';
const day = 86400000;
const $ = id => document.getElementById(id);
const formatter = new Intl.DateTimeFormat('en-GB', {dateStyle:'medium', timeZone:'Europe/London'});
const format = value => Number.isFinite(Date.parse(value)) ? formatter.format(new Date(value)) : 'Date unavailable';
const link = value => {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch { return null; }
};
const list = value => Array.isArray(value) ? value : [];
const str = (value, limit=350) => typeof value === 'string' ? value.slice(0,limit) : '';
const cleanTitle = value => str(value).replace(/^CC-\d+\s*-\s*/, '').replace(/^CISA KEV addition:\s*/, '');
const row = item => item && typeof item.id === 'string' && str(item.title) && link(item.url);
const registry = new Map();
let filter = 'retail', shown = 7, current = null;
let saved = readSaved();
let sourcesByFilter = {retail:[], wider:[], kev:[]};

function readSaved() {
  try {
    return list(JSON.parse(localStorage.getItem(followupStorage) || '[]')).slice(0,200)
      .filter(item => row(item) && ['Open', 'Reviewed'].includes(item.status));
  } catch { return []; }
}

function record(item) {
  const known = registry.get(item.id);
  const merged = known ? {...known,...Object.fromEntries(Object.entries(item).filter(([,value]) => value != null && value !== ''))} : item;
  registry.set(item.id, merged);
  return merged;
}

function node(tag, value, className) {
  const result = document.createElement(tag);
  if (value) result.textContent = value;
  if (className) result.className = className;
  return result;
}

async function fetchPublic(name) {
  try {
    const response = await fetch(new URL(name + '?desk=' + Math.floor(Date.now() / 60000), upstream),
      {credentials:'omit', cache:'no-store', signal:AbortSignal.timeout(7000)});
    return response.ok ? await response.json() : null;
  } catch { return null; }
}

const labels = {ncsc:'UK NCSC',cisa:'US CISA',cert_eu_advisories:'CERT-EU advisories',
 cert_eu_briefs:'CERT-EU cyber briefs',nhs_cyber:'NHS England',moj_cyber:'Ministry of Justice',
 treasury_cyber:'HM Treasury',dsit_cyber:'DSIT',sans:'SANS Internet Storm Center'};

function sourceRow(item, section) {
  if (!row(item)) return null;
  return {id:link(item.url), title:cleanTitle(item.title), date:item.published_at || item.date,
    url:link(item.url), publisher:str(item.publisher || labels[item.source] || item.source,120), section};
}

function advisoryRow(item) {
  const result = sourceRow(item,'Known exploited');
  const evidence = list(item?.classification?.vulnerabilities).find(item => item?.kev === true);
  if (!result || !evidence || !/^CVE-\d{4}-\d{4,15}$/.test(evidence.id)) return null;
  return {...result, cve:evidence.id, reported:true,
    date: item.first_seen_at || result.date,
    ranges:list(evidence.remediation?.affected_versions).slice(0,8),
    advisories:list(evidence.remediation?.vendor_advisories).map(link).filter(Boolean).slice(0,4)};
}

function briefingItems(document, status) {
  if (!document || document.schema_version !== 3 || document.generated_at !== status?.generated_at) return [];
  const selected = new Set(list(document.selection?.facts));
  return list(document.sources).filter(source => row(source) && selected.has(source.id)).flatMap(source => {
    const decision = document.decisions?.[source.id];
    if (!decision) return [];
    const verifiedDate = Date.parse(status.validated_at);
    return [{id:link(source.url),url:link(source.url),title:cleanTitle(source.title),publisher:str(source.publisher,120),
      date:source.publication_date, section:'Briefing evidence', cve:source.kev_cve,
      decision:str(decision.status,30), previousEvidence:str(decision.last_seen,10),
      stale:status.state !== 'available' || !Number.isFinite(verifiedDate) ||
        Date.now() - verifiedDate > (document.period === 'weekly' ? day * 8 : day * 1.5),
      ranges:list(decision.remediation?.affected_versions).slice(0,8),
      advisories:list(decision.remediation?.vendor_advisories).map(link).filter(Boolean).slice(0,4)}];
  });
}

function selectedLabel(item) {
  if (item.stale || item.decision === 'last_available') return 'Earlier evidence';
  if (item.decision === 'updated') return 'Evidence changed';
  if (item.decision === 'open') return 'Open follow-up';
  return item.section;
}

function updateSaved() {
  try { localStorage.setItem(followupStorage,JSON.stringify(saved)); }
  catch { $('notification').textContent = 'Browser storage is unavailable. Changes last for this visit.'; }
  $('saved-count').textContent = String(saved.filter(item => item.status === 'Open').length);
  renderSaved();
}

function saveCurrent() {
  if (!current) return;
  const exists = saved.some(item => item.id === current.id);
  if (exists) {
    saved = saved.filter(item => item.id !== current.id);
    $('notification').textContent = 'Follow-up removed.';
  } else if (saved.length < 200) {
    const {id,title,url,date,publisher,section} = current;
    saved = [{id,title,url,date,publisher,section,status:'Open'}, ...saved];
    $('notification').textContent = 'Follow-up saved in this browser.';
  } else {
    $('notification').textContent = 'The follow-up list is full.';
  }
  $('detail-save').textContent = saved.some(item => item.id === current.id) ? 'Remove follow-up' : 'Save for follow-up';
  updateSaved();
}

function openDetail(item) {
  current = item;
  $('detail-title').textContent = item.title;
  $('detail-label').textContent = selectedLabel(item);
  $('detail-meta').textContent = [item.publisher, format(item.date), item.cve].filter(Boolean).join(' · ');
  const content = $('detail-content');
  content.replaceChildren();
  if (item.decision || item.reported) {
    content.append(node('p', item.cve
      ? 'Ask your technology owner or supplier whether the named product is deployed.'
      : 'Ask whoever owns your storefront or payment systems whether the named component is deployed.'));
    const ranges = list(item.ranges).map(range => {
      if (!range || !str(range.product) || !str(range.from)) return '';
      const end = range.before ? ' to before ' + str(range.before,80) : range.through ? ' through ' + str(range.through,80) : '';
      return [str(range.vendor,100), str(range.product,120), str(range.from,80) + end].filter(Boolean).join(' ');
    }).filter(Boolean);
    if (ranges.length) {
      content.append(node('p','Affected versions recorded by the CVE source'));
      const rows = node('ul');
      for (const range of ranges) rows.append(node('li',range));
      content.append(rows);
    } else {
      content.append(node('p','The collected evidence does not verify the affected versions. Check the original advisory before deciding whether to escalate.'));
    }
    if (item.previousEvidence && (item.decision === 'last_available' || item.stale)) {
      content.append(node('p','Last checked ' + format(item.previousEvidence) + '.'));
    }
    for (const [index, url] of list(item.advisories).entries()) {
      const advisory = node('a','Vendor advisory' + (item.advisories.length > 1 ? ' ' + (index + 1) : ''));
      Object.assign(advisory,{href:url,target:'_blank',rel:'noopener noreferrer'});
      const paragraph = node('p'); paragraph.append(advisory); content.append(paragraph);
    }
  } else if (item.section === 'Retail lead') {
    content.append(node('p','This report matches a retail topic. Read the source to confirm which organisation, service or product is affected.'));
  }
  $('detail-source').href = item.url;
  $('detail-save').textContent = saved.some(entry => entry.id === item.id) ? 'Remove follow-up' : 'Save for follow-up';
  if (!$('evidence').open) $('evidence').showModal();
}

function makeRow(item, kind='wire-row') {
  const button = node('button','',kind);
  button.type = 'button';
  const meta = node('span','', 'item-meta');
  meta.append(node('span',selectedLabel(item),'item-tag'));
  meta.append(document.createTextNode(' · ' + [item.publisher,format(item.date)].filter(Boolean).join(' · ')));
  button.append(meta,node('strong',item.title));
  button.addEventListener('click',()=>openDetail(registry.get(item.id) || item));
  const result = node('li');
  result.append(button);
  return result;
}

function empty(copy) { return node('li',copy,'empty'); }

function renderFeed() {
  const groups = {
    retail:'UK retail and relevant supplier reporting',
    wider:'Reporting from official sources and security research',
    kev:'CISA Known Exploited Vulnerabilities from the published snapshot',
  };
  $('feed-description').textContent = groups[filter];
  const needle = $('search').value.trim().toLowerCase();
  const hits = sourcesByFilter[filter].filter(item => [item.title,item.publisher,item.cve].join(' ').toLowerCase().includes(needle));
  $('wire-list').replaceChildren(...(hits.length ? hits.slice(0,shown).map(item=>makeRow(item)) : [empty('No matching reports in this snapshot.')]));
  $('result-count').textContent = hits.length + ' matching reports';
  $('more').hidden = hits.length <= shown;
}

function renderSaved() {
  const view = $('saved-list');
  if (!saved.length) {
    view.replaceChildren(empty('Save an item from the evidence panel to follow it up later.'));
    return;
  }
  view.replaceChildren(...saved.map(item => {
    const result = makeRow(item);
    const control = node('button',item.status === 'Open' ? 'Mark reviewed' : 'Reopen', 'outline');
    control.type = 'button';
    control.addEventListener('click', () => {
      const status = item.status === 'Open' ? 'Reviewed' : 'Open';
      saved = saved.map(entry => entry.id === item.id ? {...entry,status} : entry);
      $('notification').textContent = 'Follow-up marked ' + status.toLowerCase() + '.';
      updateSaved();
      const controls = [...view.querySelectorAll('.outline')];
      controls[saved.findIndex(entry => entry.id === item.id)]?.focus();
    });
    result.append(node('p',item.status,'item-meta'),control);
    return result;
  }));
}

document.querySelectorAll('[data-filter]').forEach(button => button.addEventListener('click', () => {
  filter = button.dataset.filter;
  shown = 7;
  document.querySelectorAll('[data-filter]').forEach(tab=>tab.setAttribute('aria-pressed',String(tab === button)));
  renderFeed();
}));
function showView(button) {
  const showSaved = button.dataset.view === 'saved';
  $('saved').hidden = !showSaved;
  $('desk').hidden = showSaved;
  document.querySelectorAll('[data-view]').forEach(tab=>tab === button ? tab.setAttribute('aria-current','page') : tab.removeAttribute('aria-current'));
  if (showSaved) renderSaved();
}

document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => showView(button)));
if (new URLSearchParams(location.search).get('view') === 'follow-ups') {
  showView(document.querySelector('[data-view="saved"]'));
}
$('search').addEventListener('input', () => {shown = 7; renderFeed();});
$('more').addEventListener('click', () => {
  const first = shown;
  shown += 7;
  renderFeed();
  $('wire-list').querySelectorAll('button')[first]?.focus();
});
$('detail-save').addEventListener('click',saveCurrent);
$('saved-count').textContent = String(saved.filter(item => item.status === 'Open').length);
$('issue-date').textContent = formatter.format(new Date());

async function loadDesk() {
  const [status, retail, official, research, threats, daily, weekly] = await Promise.all(
    ['intelligence_status.json','sector_updates.json','official_updates.json','press_updates.json',
     'threats.json','daily_briefing.json','weekly_briefing.json'].map(fetchPublic)
  );
  const distinct = items => [...new Map(items.filter(Boolean).map(item => [item.id,item])).values()]
    .sort((a,b)=>(Date.parse(b.date) || 0) - (Date.parse(a.date) || 0));
  sourcesByFilter.retail = distinct(list(retail?.records).map(item=>sourceRow(item,'Retail lead')));
  const retailUrls = new Set(sourcesByFilter.retail.map(item=>item.id));
  sourcesByFilter.wider = distinct([...list(official?.stories),...list(research?.stories)]
    .map(item=>sourceRow(item,item?.source === 'sans' ? 'Research' : 'Public reporting')))
    .filter(item=>!retailUrls.has(item.id));
  sourcesByFilter.kev = distinct(list(threats).map(advisoryRow));
  Object.values(sourcesByFilter).flat().forEach(record);
  const dailyItems = briefingItems(daily,status?.daily).map(record);
  const weeklyItems = briefingItems(weekly,status?.weekly).map(record);
  $('retail-count').textContent = retail ? sourcesByFilter.retail.length : '—';
  $('kev-count').textContent = Array.isArray(threats) ? sourcesByFilter.kev.length : '—';
  $('story-count').textContent = official || research ? sourcesByFilter.wider.length : '—';
  const checked = status?.collection?.checked_at;
  const age = Date.now() - Date.parse(checked);
  $('coverage').textContent = !Number.isFinite(age) ? 'Collection status unavailable' :
    (age > 90 * 60000 ? 'Older snapshot' : status.collection.state === 'current' ? 'Public snapshot' : 'Partial or retained snapshot') +
      ' · checked ' + new Intl.DateTimeFormat('en-GB',{dateStyle:'medium',timeStyle:'short',timeZone:'Europe/London'}).format(new Date(checked)) + ' UK time';
  const lead = dailyItems[0];
  $('lead-label').textContent = lead?.stale ? 'Earlier briefing' : 'Worth checking';
  $('lead-title').textContent = lead?.title || (daily ? 'No priority follow-ups in the daily edition' : 'Daily briefing unavailable');
  $('lead-copy').textContent = lead ? (lead.cve
    ? 'Confirm whether the affected product is deployed before escalating.'
    : 'Ask your storefront owner or agency whether the named component is in use.') :
    (daily ? 'Browse the public feed and known exploited vulnerabilities below.' : 'Use the feeds below while the briefing is unavailable.');
  if (lead) {
    $('lead-action').hidden = false;
    $('lead-action').addEventListener('click',()=>openDetail(lead));
  }
  $('weekly').replaceChildren(...(weeklyItems.length ? weeklyItems.map(item=>makeRow(item,'weekly-row')) :
    [empty(weekly ? 'No follow-ups in the available edition.' : 'Weekly briefing unavailable.')]));
  const states = [
    ['Vulnerability collection',str(status?.collection?.state,30) || 'unavailable'],
    ['Official reporting',official ? (Object.values(official.sources || {}).includes('unavailable') ? 'partial' : 'available') : 'unavailable'],
    ['Security research',research ? (research.research === 'unavailable' ? 'unavailable' : 'available') : 'unavailable'],
  ];
  $('sources').replaceChildren(...states.map(([label,state])=>{
    const item = node('li'); item.append(node('span', label),node('strong',state)); return item;
  }));
  renderFeed();
}

function redirectDashboardLink() {
  if (!location.hash || location.hash === '#main') return false;
  location.replace('./classic.html' + location.search + location.hash);
  return true;
}

if (!redirectDashboardLink()) {
  window.addEventListener('hashchange', redirectDashboardLink);
  await loadDesk();
}
