import {useEffect, useState} from 'react'
import {citedTechniques, collectionState, object, recordHref, safeUrl, severity, showDate} from './data'
import type {BriefingStatus, Observation, Period, Snapshot, Threat} from './data'
import {Empty, External, Panel, State} from './ui'
import {BriefingFallback} from './activity'
import {SaveForReview} from './reviewQueue'

const stackKey = 'cti_my_tech_stack'
const dismissKey = 'dismissedFlashKeys'
const words = (value: string) => value.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}]+/gu)?.join(' ') || ''

function readList(storage: 'localStorage' | 'sessionStorage', key: string, limit: number) {
  try {
    const entries: unknown = JSON.parse(window[storage].getItem(key) || '[]')
    return Array.isArray(entries) ? entries.filter((entry): entry is string =>
      typeof entry === 'string' && entry.trim().length > 0 && entry.length <= 500).slice(0, limit) : []
  } catch { return [] }
}

export function useMyStack() {
  const [stack, setStack] = useState(() => readList('localStorage', stackKey, 50))
  function update(entries: string[]) {
    setStack(entries)
    try {
      if (entries.length) localStorage.setItem(stackKey, JSON.stringify(entries))
      else localStorage.removeItem(stackKey)
    } catch { /* Preferences remain in memory when storage is disabled. */ }
  }
  return {stack, update}
}

export function stackMatch(record: Threat, entries: string[]) {
  const terms = entries.flatMap(entry => entry.split('|').map(words)).filter(Boolean)
  const phrase = (text: string, term: string) => (' ' + words(text) + ' ').includes(' ' + term + ' ')
  const products = Array.isArray(record.affected_products) ? record.affected_products : []
  if (terms.some(term => products.some(product => product && ['cisa_kev', 'cve_list'].includes(product.source)
      && typeof product.vendor === 'string' && typeof product.product === 'string' && phrase(product.vendor + ' ' + product.product, term)))) {
    return 'Declared product match'
  }
  const context = [record.title, record.summary, ...(Array.isArray(record.tags) ? record.tags : []),
    ...(Array.isArray(record.cves) ? record.cves : [])].join(' ')
  return terms.some(term => phrase(context, term)) ? 'Topic match' : ''
}

export function MyStack({snapshot, stack, update}: {snapshot: Snapshot | null; stack: string[]; update: (entries: string[]) => void}) {
  const [input, setInput] = useState('')
  const [status, setStatus] = useState('')
  const records = (snapshot?.threats || []).map(row => ({row, match: stackMatch(row, stack)})).filter(result => result.match)
  function add() {
    const entry = input.trim()
    if (!words(entry)) return
    if (stack.some(value => value.toLowerCase() === entry.toLowerCase())) {
      setStatus('That entry is already saved.')
      return
    }
    if (stack.length >= 50) {
      setStatus('Remove an entry before adding another.')
      return
    }
    update([...stack, entry])
    setInput('')
    setStatus('Entry saved.')
  }
  return <>
    <Panel title="Technology preferences" detail="Saved only in this browser. A match is a lead for reviewing public evidence.">
      <form className="filterbar" onSubmit={event => {event.preventDefault(); add()}}>
        <label>Product or topic<input value={input} maxLength={120} placeholder="Product, topic or CVE"
          onChange={event => setInput(event.target.value)}/></label>
        <button className="button" type="submit">Add to My Stack</button>
        <button className="button" type="button" disabled={!stack.length} onClick={() => {update([]); setStatus('My Stack cleared.')}}>Clear My Stack</button>
      </form>
      <p className="count" role="status">{status}</p>
      <ul className="tool-list">{stack.map(entry => <li key={entry}><span>{entry}</span>
        <button className="button" type="button" aria-label={'Remove ' + entry}
          onClick={() => {update(stack.filter(value => value !== entry)); setStatus('Entry removed.')}}>Remove</button></li>)}</ul>
      {!stack.length && <Empty title="My Stack is empty"/>}
    </Panel>
    <Panel title="Matching vulnerability records" detail="Declared product matches and broader topic matches are labelled separately.">
      <ul className="tool-list">{records.map(({row, match}) => <li key={row.id}><a href={recordHref('radar', row.id)}>{row.title}</a><span>{match}</span></li>)}</ul>
      {!records.length && <Empty title={snapshot?.threats ? 'No records match My Stack' : 'Vulnerability snapshot unavailable'}/>}
    </Panel>
  </>
}

export function Flash({snapshot}: {snapshot: Snapshot | null}) {
  const [dismissed, setDismissed] = useState(() => readList('sessionStorage', dismissKey, 30))
  const alert = snapshot?.flash
  const state = collectionState(snapshot)
  if (!alert || !['Current', 'Incomplete'].includes(state) || dismissed.includes(alert.url) || dismissed.includes(alert.id)) return null
  return <section className="notice flash" aria-label="Flash alert">
    <div><strong>Flash alert · {alert.title}</strong>{alert.advisory && <p>{alert.advisory}</p>}
      <a href={recordHref('radar', alert.id)}>Open vulnerability evidence</a></div>
    <button type="button" className="button" onClick={() => {
      const next = [...dismissed, alert.url].slice(-30)
      setDismissed(next)
      try {sessionStorage.setItem(dismissKey, JSON.stringify(next))} catch { /* Session controls still work in memory. */ }
    }}>Dismiss alert</button>
  </section>
}

const tactics = {
  'Initial access': [['T1190', 'Exploit Public-Facing Application'], ['T1195', 'Supply Chain Compromise'], ['T1566', 'Phishing']],
  'Credential access': [['T1110', 'Brute Force'], ['T1078', 'Valid Accounts']],
  'Collection': [['T1056.004', 'Credential API Hooking'], ['T1005', 'Data from Local System']],
  'Impact': [['T1486', 'Data Encrypted for Impact'], ['T1499', 'Endpoint Denial of Service']]
}

export function Mitre({snapshot}: {snapshot: Snapshot | null}) {
  if (!snapshot?.threats) return <Empty title="Technique evidence unavailable"/>
  const totals = new Map<string, number>()
  for (const row of snapshot.threats) {
    for (const id of new Set(citedTechniques(row))) totals.set(id, (totals.get(id) || 0) + 1)
  }
  const listed = new Set(Object.values(tactics).flat().map(([id]) => id))
  const extra = [...totals.keys()].filter(id => !listed.has(id)).sort().map(id => [id, 'Additional cited technique'])
  return <>
    <div className="notice"><State>{collectionState(snapshot)}</State><span>Counts reflect source citations. Select a technique to open its records in Radar.</span></div>
    <div className="tools-grid">{Object.entries({...tactics, ...(extra.length ? {'Other cited techniques': extra} : {})}).map(([group, items]) =>
      <Panel key={group} title={group}><ul className="tool-list">{items.map(([id, name]) => <li key={id}>
        <a href={'#/radar?technique=' + id}><strong>{id}</strong> {name}</a><span>{totals.get(id) || 0}</span>
      </li>)}</ul></Panel>)}</div>
  </>
}

const titles = ['Facts and attributed reporting', 'Assessments', 'Recommendations']
type Briefing = {operational: boolean; decisionBriefing: boolean; weeklyTopics: {topic: string; current: number; previous: number}[]; sections: {title: string; rows: {text: string; id: string}[]}[]; sources: {id: string; publisher: string; url: string; advisories: string[]}[]; stale: boolean; method: string; partial: boolean}

async function readBriefing(period: Period, status: BriefingStatus): Promise<Briefing> {
  const fetchFile = (suffix: string) => fetch('./data/' + period + suffix + '?edition=' +
    encodeURIComponent(status.validated_at || ''), {cache: 'no-store', signal: AbortSignal.timeout(6000)})
  const [evidence, summary] = await Promise.all([fetchFile('_briefing.json'), fetchFile('_summary.md')])
  if (!evidence.ok || !summary.ok) throw Error('Published briefing files are unavailable.')
  const json: unknown = await evidence.json()
  const markdown = (await summary.text()).replace(/\r\n/g, '\n')
  if (!object(json) || ![1, 2, 3].some(version => version === json.schema_version) || json.period !== period || json.generated_at !== status.generated_at ||
    json.validated_at !== status.validated_at || !Array.isArray(json.sources) || !object(json.selection) ||
    !markdown.startsWith((json.method === 'deterministic' ? 'Deterministic' : 'AI-assisted') + ' selection of public-source evidence.\n') || !markdown.includes('\nSources\n')) {
    throw Error('Briefing files do not match the validated publication.')
  }
  const decisionBriefing = json.schema_version === 3
  const operational = json.schema_version === 2 || decisionBriefing
  const weeklyTopics: Briefing['weeklyTopics'] = []
  if (json.schema_version === 2) {
    if (!object(json.weekly_topics)) throw Error('Missing weekly headline comparison.')
    for (const [topic, counts] of Object.entries(json.weekly_topics)) {
      if (period !== 'weekly' || topic.length > 80 || !Array.isArray(counts) || counts.length !== 2 ||
          !counts.every(count => Number.isInteger(count) && count >= 0 && count <= 1000)) {
        throw Error('Invalid weekly headline comparison.')
      }
      weeklyTopics.push({topic, current: counts[0], previous: counts[1]})
    }
    weeklyTopics.sort((a, b) => b.current - a.current || b.previous - a.previous || a.topic.localeCompare(b.topic))
  }
  const decisions = object(json.decisions) ? json.decisions : null
  if (decisionBriefing && !decisions) throw Error('Missing decision evidence.')
  const sourceMap = new Map<string, Briefing['sources'][number]>()
  for (const source of json.sources) {
    const url = object(source) ? safeUrl(source.url) : null
    if (!object(source) || typeof source.id !== 'string' || typeof source.publisher !== 'string' || !url || sourceMap.has(source.id)) {
      throw Error('Invalid briefing source.')
    }
    const decision = decisions?.[source.id]
    const remediation = object(decision) && object(decision.remediation) ? decision.remediation : null
    const advisories = remediation && Array.isArray(remediation.vendor_advisories)
      ? remediation.vendor_advisories.map(safeUrl).filter((url): url is string => Boolean(url)).slice(0, 4) : []
    sourceMap.set(source.id, {id: source.id, url, publisher: source.publisher, advisories})
  }
  const keys = ['facts', 'assessments', 'recommendations']
  const body = markdown.split('\nSources\n')[0]
  const collected = new Map(titles.map(title => [title, [] as {text: string; id: string}[]]))
  let heading = ''
  for (const line of body.split('\n')) {
    if (titles.includes(line)) heading = line
    else if (line.startsWith('- ')) {
      const match = line.match(/^- (.+) \[([^\]]+)\]$/)
      if (!match || !collected.has(heading)) throw Error('Invalid briefing entry.')
      collected.get(heading)!.push({text: match[1], id: match[2]})
    }
  }
  const sections = titles.map((title, index) => {
    const rows = collected.get(title)!
    const expected = json.selection as Record<string, unknown>
    if (!Array.isArray(expected[keys[index]]) || JSON.stringify(rows.map(row => row.id)) !== JSON.stringify(expected[keys[index]]) ||
      rows.some(row => !sourceMap.has(row.id) || !collected.get(titles[0])?.some(fact => fact.id === row.id))) {
      throw Error('Invalid briefing evidence references.')
    }
    return {title, rows}
  })
  if (!sections[0].rows.length && (json.method !== 'deterministic' || sourceMap.size)) throw Error('Briefing contains no verified facts.')
  const maxAge = (period === 'daily' ? 36 : 8 * 24) * 3600000
  const sources = sections[0].rows.map(row => sourceMap.get(row.id)!)
  return {operational, decisionBriefing, weeklyTopics, sections, sources, partial: json.coverage === 'partial', method: json.method === 'deterministic' ? 'Deterministic' : 'AI-assisted', stale: status.state !== 'available' || Date.now() - Date.parse(status.generated_at || '') > maxAge}
}

export function Briefings({snapshot, period, compact = false, queue = false}: {snapshot: Snapshot | null; period: Period; compact?: boolean; queue?: boolean}) {
  const status = snapshot?.briefings[period]
  const [result, setResult] = useState<{value: Briefing | null; key: string} | null>(null)
  const key = period + '|' + status?.generated_at + '|' + status?.validated_at + '|' + status?.state
  const generated = status?.generated_at
  const validated = status?.validated_at
  const state = status?.state
  useEffect(() => {
    if (!generated || !validated || !state) return
    let active = true
    void readBriefing(period, {generated_at: generated, validated_at: validated, state})
      .then(value => {if (active) setResult({value, key})})
      .catch(() => {if (active) setResult({value: null, key})})
    return () => {active = false}
  }, [period, generated, validated, state, key])
  const briefing = result?.key === key ? result.value : undefined
  return <Panel title={queue ? 'Worth checking' : period === 'daily' ? 'Daily intelligence briefing' : 'Weekly intelligence briefing'}
    detail={queue ? 'Specific checks from the daily briefing.' : briefing ? briefing.method + ' selection of public-source evidence' : undefined}>
    {compact ? <a href="#/briefings/daily">Read the daily briefing</a> : <nav aria-label="Briefing editions" className="inline-links">
      <a href="#/briefings/daily" aria-current={period === 'daily' ? 'page' : undefined}>Daily</a>
      <a href="#/briefings/weekly" aria-current={period === 'weekly' ? 'page' : undefined}>Weekly</a>
      <a href="#/roundup">Editorial roundup</a>
    </nav>}
    {briefing ? <div className="briefing-body">
      <div className={queue ? 'hub-meta' : 'notice'}>
        <State>{briefing.stale ? 'Stale' : 'Validated'}</State><span>{showDate(validated, true)} UK time</span>
      </div>
      {briefing.partial && <p>Some sources were unavailable during collection.</p>}
      {!briefing.sources.length && <p>{briefing.decisionBriefing ? 'No items met the follow-up threshold in the available evidence.' :
        'No eligible evidence was available in the reporting window.'}</p>}
      {!compact && Boolean(briefing.weeklyTopics.length) && <section>
        <h3>Changes in headline coverage</h3>
        <p>Distinct headlines in the available feeds over the latest seven calendar dates and the preceding seven. Counts reflect reporting coverage.</p>
        <ul>{briefing.weeklyTopics.map(({topic, current, previous}) => <li key={topic}>
          <strong>{topic}</strong> · {current} this week, {previous} in the previous seven days
        </li>)}</ul>
      </section>}
      {briefing.operational && briefing.sections[0].rows.length > 0 && <section>
        {!queue && <h3>{period === 'daily' ? 'What to look into today' : 'What to follow up this week'}</h3>}
        <ul className="record-list">{(compact ? briefing.sections[0].rows.slice(0, 2) : briefing.sections[0].rows).map(row => {
          const source = briefing.sources.find(item => item.id === row.id)!
          const relevance = briefing.sections[1].rows.find(item => item.id === row.id)
          const action = briefing.sections[2].rows.find(item => item.id === row.id)
          const threat = queue ? snapshot?.threats?.find(item => safeUrl(item.url) === source.url) : undefined
          const story = queue ? snapshot?.stories.find(item => safeUrl(item.url) === source.url) : undefined
          return <li key={row.id}><div>
            {queue && (story || threat) ? <h3>{(story || threat)!.title}</h3> : <p><strong>{row.text}</strong></p>}
            {relevance && !queue && <p><strong>Who should check</strong> · {relevance.text}</p>}
            {action && <p><strong>What to check</strong> · {action.text}</p>}
            <External url={source.url}>{'Read the original · ' + source.publisher}</External>
            {threat ? <SaveForReview item={{...threat, kind: 'radar'}}/> :
              story ? <SaveForReview item={{...story, kind: 'feed'}}/> : null}
            {source.advisories.map((url, index) => <p key={url}>
              <External url={url}>{source.advisories.length > 1 ? 'Vendor advisory ' + (index + 1) : 'Vendor advisory'}</External>
            </p>)}
          </div></li>
        })}</ul>
      </section>}
      {!briefing.operational && briefing.sections.filter(section => section.rows.length).map(section => <section key={section.title}>
        <h3>{section.title}</h3><ul>{(compact ? section.rows.slice(0, 2) : section.rows).map(row => <li key={row.id}>{row.text} <a href={'#' + period + '-source-' + row.id}
          onClick={event => {event.preventDefault(); document.getElementById(period + '-source-' + row.id)?.focus()}}>[{row.id}]</a></li>)}</ul>
      </section>)}
      {!queue && <><section><h3>Sources</h3><ul>{briefing.sources.map(source => <li key={source.id} id={period + '-source-' + source.id} tabIndex={-1}>
        <External url={source.url}>{'[' + source.id + '] ' + source.publisher}</External>
      </li>)}</ul></section>
      <a href={'./data/' + period + '_briefing.json'}>Download evidence and selection JSON</a></>}
    </div> : <>
      <Empty title={briefing === null ? 'Briefing validation or loading failed' : !snapshot || generated && validated ?
        'Loading briefing evidence' : state === 'failed' ? 'Latest briefing generation or validation failed' : 'No validated briefing available'}/>
      {!queue && snapshot && (briefing === null || !generated || !validated) && <BriefingFallback snapshot={snapshot} period={period}/>}
    </>}
  </Panel>
}

function SourceCounts({value}: {value?: Observation}) {
  if (!value) return null
  return <span>Retrieved {value.retrieved} · Accepted {value.accepted} · Rejected {value.rejected} · Deduplicated {value.deduplicated}
    <br/>Newest source publication {showDate(value.newest, true)} · Last successful check {showDate(value.last_success_at, true)}
    {value.reason && <><br/>{value.reason}</>}</span>
}

export function Health({snapshot, refresh}: {snapshot: Snapshot | null; refresh: () => void}) {
  const collection = snapshot?.collection
  const prepared = snapshot?.siteStatus
  const state = collectionState(snapshot)
  const mismatched = Boolean(prepared?.data_updated_at && collection?.data_updated_at && prepared.data_updated_at !== collection.data_updated_at)
  return <>
    <Panel title="Collection and validation" trailing={<button className="button" onClick={refresh}>Reload published data</button>}>
      <div className="notice"><State>{state}</State><span>Last successful collection · {showDate(collection?.last_success_at, true)} UK time</span></div>
      {state === 'Stale' && <p>The published vulnerability snapshot is older than 90 minutes.</p>}
      {state === 'Failed' && <p>The latest vulnerability collection failed. Previously collected records are retained.</p>}
      {state === 'Incomplete' && <p>Some vulnerability sources failed. Available and retained records are shown.</p>}
      {mismatched && <p className="notice">Pages returned files from different snapshots. Reload published data to check again.</p>}
      <dl className="assurance"><div><dt>Last collection attempt</dt><dd>{showDate(collection?.checked_at, true)}</dd></div>
        <div><dt>Last successful Pages deployment served</dt><dd>{showDate(prepared?.served_at, true)}</dd></div>
        <div><dt>Last new intelligence discovered</dt><dd>{showDate(snapshot?.lastNewAt, true)}</dd></div>
        <div><dt>Last browser check completed</dt><dd>{showDate(snapshot?.browserCheckedAt, true)}</dd></div>
        {(['daily', 'weekly'] as const).map(period => <div key={period}><dt>{period === 'daily' ? 'Daily' : 'Weekly'} briefing</dt>
          <dd>{snapshot?.briefings[period]?.state || 'Unavailable'} · {showDate(snapshot?.briefings[period]?.validated_at, true)}</dd></div>)}
        <div><dt>Headline coverage</dt><dd>{snapshot?.storyCoverage || 'Unavailable'}</dd></div>
        <div><dt>Automated retail collection</dt><dd>{snapshot?.retail?.coverage || 'Unavailable'} · {showDate(snapshot?.retail?.checked_at, true)}</dd></div></dl>
      <ul className="tool-list">{(Array.isArray(collection?.feeds) ? collection.feeds : [])
        .filter(feed => typeof feed?.name === 'string').map(feed => <li key={feed.name}><span>{feed.name}</span>
          <span>{feed.state === 'success' ? 'Last check succeeded' : 'Last check failed'}</span>
          <SourceCounts value={feed.observation}/></li>)}</ul>
    </Panel>
    <Panel title="Headline source checks" detail="Feed check times can advance while the newest published headline stays the same. Times are UK local.">
      <ul className="tool-list">{snapshot?.headlineChecks.map(feed => <li key={feed.name}>
        <span>{feed.name}</span><span>{feed.coverage} · {showDate(feed.checkedAt, true)}</span><SourceCounts value={feed.observation}/>
      </li>)}</ul>
    </Panel>
    <Panel title="Exports and methodology" detail="Public-source report exports and evidence standards.">
      <ul className="tool-list"><li><a href="./data/threats.stix.json">STIX 2.1 report bundle</a></li><li><a href="./data/feed.xml">RSS intelligence feed</a></li>
        <li><a href="./SOURCES.md">Approved sources and attribution</a></li><li><a href="./SCORING.md">Scoring methodology</a></li>
        <li><a href="#/radar">Filter and export vulnerability CSV</a></li></ul>
    </Panel>
  </>
}

function csvCell(input: unknown) {
  const value = String(input ?? '')
  const escaped = /^[\t\r\n]|^\s*[=+\-@＝＋－＠]/u.test(value) ? "'" + value : value
  return '"' + escaped.replaceAll('"', '""') + '"'
}

export function downloadRadar(rows: Threat[]) {
  const headers = ['Technical severity', 'Sector priority', 'Retail relevance', 'Evidence confidence', 'Exploitation',
    'Title', 'Subsector', 'Source', 'Date', 'Verified CVEs', 'CVEs mentioned', 'EPSS by CVE', 'Cited techniques', 'Recommendation', 'Source URL']
  const values = rows.map(row => {
    const evidence = row.classification
    return [severity(row), evidence?.score, evidence?.relevance, evidence?.confidence, evidence?.exploitation,
      row.title, row.subsector, row.source, row.date, evidence?.vulnerabilities.map(entry => entry.id).join(', '),
      Array.isArray(row.reported_cves) ? row.reported_cves.join(', ') : '', evidence?.vulnerabilities.filter(entry => entry.epss)
        .map(entry => entry.id + ' ' + entry.epss?.probability + ' (' + entry.epss?.date + ')').join(', '),
      citedTechniques(row).join(', '), row.advisory, safeUrl(row.url)]
  })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([[headers, ...values].map(row => row.map(csvCell).join(',')).join('\r\n')],
    {type: 'text/csv;charset=utf-8'}))
  link.download = 'uk_retail_threat_intel_' + new Date().toISOString().slice(0, 10) + '.csv'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
}
