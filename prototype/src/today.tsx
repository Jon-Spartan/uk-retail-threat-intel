import {useState} from 'react'
import {collectionState, recordHref, safeUrl, showDate} from './data'
import type {Snapshot, Story, Threat, Vulnerability} from './data'
import {Briefings, stackMatch} from './tools'
import {Empty, External, Panel, State} from './ui'
import {ReviewQueuePreview, SaveForReview} from './reviewQueue'
import {sectorTopics, ukRetail} from './sectorProfile'

const DAY = 86400000
type Report = {lead: Story; sources: Story[]}
type Topic = typeof ukRetail.topics[number]['id']
type Lens = 'all' | Topic

function latestReporting(stories: Story[], now: number) {
  const groups: Report[] = []
  const keys = new Map<string, Report>()
  for (const story of stories) {
    const age = now - Date.parse(story.date)
    const evidence = safeUrl(story.evidence)
    const url = safeUrl(story.url)
    if (!url || !Number.isFinite(age) || age < 0 || age > 7 * DAY) continue
    const headline = story.title.toLowerCase().replace(/^(?:cc-\d+\s*-?\s*)/i, '')
      .replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
    const matches = [evidence, url, headline].filter((key): key is string => Boolean(key))
    const existing = matches.map(key => keys.get(key)).find(Boolean)
    const group = existing || {lead: story, sources: []}
    if (!existing) groups.push(group)
    if (!group.sources.some(entry => entry.url === url)) group.sources.push(story)
    if (story.kind === 'Official' && group.lead.kind !== 'Official') group.lead = story
    matches.forEach(key => keys.set(key, group))
  }
  return groups
}

type RetailRow = {
  key: string; kind: 'retail' | 'feed'; id: string; title: string; date: string; url: string;
  direct: boolean; summary?: string; label: string; topics: Topic[]; sources: {url: string; name: string}[]
}

function retailRows(snapshot: Snapshot, reports: Report[], now: number): RetailRow[] {
  const records = snapshot.retail?.records || []
  const trackedUrls = new Set(records.flatMap(record => record.timeline.map(entry => entry.url)))
  const reviewed = records.flatMap((record): RetailRow[] => {
    const evidence = record.timeline.at(-1)
    if (!evidence) return []
    const age = now - Date.parse(evidence.date)
    if (!Number.isFinite(age) || age < 0 || age > (record.automated ? 7 : 30) * DAY) return []
    const reviewed = !record.automated
    const direct = record.relevance === 'uk_direct' || (ukRetail.direct.test(record.title) && ukRetail.relevant.test(record.title))
    return [{key: 'retail:' + record.id, kind: 'retail', id: record.id, title: record.title, date: evidence.date,
      url: evidence.url, direct, summary: reviewed ? evidence.summary : undefined,
      topics: sectorTopics(ukRetail, record.title, record.functions).map(topic => topic.id),
      label: reviewed && evidence.kind === 'update' ? 'Disclosure update' : direct ? 'UK retail' : 'Sector-related',
      sources: [{name: evidence.publisher, url: evidence.url}]}]
  })
  const reporting = reports.flatMap(({lead, sources}): RetailRow[] => {
    if (sources.some(source => trackedUrls.has(source.url))) return []
    const topics = sectorTopics(ukRetail, lead.title).map(topic => topic.id)
    const explicitRetail = ukRetail.relevant.test(lead.title)
    if (!explicitRetail && !topics.length) return []
    const direct = explicitRetail && ukRetail.direct.test(lead.title)
    return [{key: 'feed:' + lead.id, kind: 'feed', id: lead.id, title: lead.title, date: lead.date,
      url: lead.url, direct, topics, label: direct ? 'UK retail' : 'Retail relevance to check',
      sources: sources.slice(0, 3).map(source => ({name: source.source, url: source.url}))}]
  })
  const recent = (row: RetailRow) => now - Date.parse(row.date) <= 7 * DAY
  return [...reviewed, ...reporting].sort((a, b) => Number(recent(b)) - Number(recent(a)) ||
    Number(b.direct) - Number(a.direct) || Date.parse(b.date) - Date.parse(a.date))
}

function VulnerabilityScan({snapshot, stack}: {snapshot: Snapshot | null; stack: string[]}) {
  const [filter, setFilter] = useState<'kev' | 'versions' | 'watchlist'>('kev')
  const state = collectionState(snapshot)
  const seen = new Set<string>()
  const visible = (snapshot?.threats || []).flatMap((record): {record: Threat; cve: Vulnerability; match: string}[] => {
    const match = stackMatch(record, stack)
    return (record.classification?.vulnerabilities || []).flatMap(cve => {
      if (seen.has(cve.id) || (filter === 'kev' && cve.kev !== true) ||
          (filter === 'versions' && !cve.remediation?.affected_versions?.length) ||
          (filter === 'watchlist' && !match)) return []
      seen.add(cve.id)
      return [{record, cve, match}]
    })
  }).sort((a, b) => Number(a.record.carried_forward || false) - Number(b.record.carried_forward || false) ||
    Number(Boolean(b.match)) - Number(Boolean(a.match)) ||
    (Date.parse(b.record.first_seen_at || '') || 0) - (Date.parse(a.record.first_seen_at || '') || 0)).slice(0, 6)
  return <Panel title="Vulnerability scan" detail="Compare known exploitation, affected versions and your saved technology preferences."
    trailing={<a href="#/radar">Open Vulnerability Radar</a>}>
    <div className="hub-filters" role="group" aria-label="Vulnerability filters">
      {([['kev', 'Known exploited'], ['versions', 'Affected versions listed'], ['watchlist', 'My Stack matches']] as const).map(([id, label]) =>
        <button className="button" type="button" key={id} aria-pressed={filter === id} onClick={() => setFilter(id)}>{label}</button>)}
    </div>
    {visible.length ? <ul className="hub-vulnerabilities">{visible.map(({record, cve, match}) => {
      const range = cve.remediation?.affected_versions?.[0]
      const advisory = cve.remediation?.vendor_advisories?.find(url => safeUrl(url))
      return <li key={cve.id}>
        <p className="hub-meta">{cve.id} · {cve.kev === true ? 'Known exploited' : 'See evidence'}
          {record.carried_forward ? ' · Retained' : ''}{match ? ' · ' + match : ''}</p>
        <h3><a href={recordHref('radar', record.id)}>{record.title}</a></h3>
        {range && <p>{range.vendor} {range.product} · {range.from}{range.before ? ' to before ' + range.before : range.through ? ' through ' + range.through : ''}
          {cve.remediation!.affected_versions.length > 1 && ' · More ranges in Radar'}</p>}
        {advisory ? <External url={advisory}>Vendor advisory</External> : <External url={record.url}>Original evidence</External>}
      </li>
    })}</ul> : <Empty title={filter === 'watchlist' && !stack.length ? 'No technologies saved in My Stack' :
      state === 'Unavailable' || state === 'Failed' ? 'Vulnerability data unavailable' : 'No records match this view'}>
      {filter === 'watchlist' && <a href="#/stack">Open My Stack</a>}
    </Empty>}
  </Panel>
}

export function Today({snapshot, stack}: {snapshot: Snapshot | null; stack: string[]}) {
  const [lens, setLens] = useState<Lens>('all')
  const state = collectionState(snapshot)
  const now = Date.now()
  const reporting = latestReporting(snapshot?.stories || [], now)
  const rows = snapshot ? retailRows(snapshot, reporting, now) : []
  const scoped = rows.filter(row => lens === 'all' || row.topics.includes(lens))
  const retailUrls = new Set(rows.flatMap(row => row.sources.map(source => source.url)))
  const wider = reporting.filter(group => !group.sources.some(source => retailUrls.has(source.url))).slice(0, 5)
  return <>
    <div className="hub-toolbar">
      <div className="hub-filters" role="group" aria-label="UK retail filters">
        <button className="button" type="button" aria-pressed={lens === 'all'} onClick={() => setLens('all')}>All retail</button>
        {ukRetail.topics.map(topic => <button className="button" type="button" key={topic.id}
          aria-pressed={lens === topic.id} onClick={() => setLens(topic.id)}>{topic.label}</button>)}
      </div>
      <div className="hub-coverage">
        <State>{snapshot?.storyCoverage || 'Loading'}</State>
        <span>Vulnerabilities {state.toLowerCase()}</span>
        <a href="#/health">Source health</a>
      </div>
    </div>
    <div className="hub-desk">
      <div className="hub-column hub-retail">
        <Panel title="UK retail & suppliers" detail="Reporting from the last seven days and disclosures from the last 30."
          trailing={<a href="#/retail">Retail intelligence</a>}>
          <p className="sr-only" role="status">{scoped.length} retail items match the selected filter</p>
          {scoped.length ? <ol className="hub-stream">{scoped.slice(0, 4).map(row => <li key={row.key}>
            <div className="hub-meta"><span className="hub-signal" data-direct={row.direct}>{row.label}</span>
              <time dateTime={row.date}>{showDate(row.date)}</time>
              {ukRetail.topics.filter(topic => row.topics.includes(topic.id)).map(topic => <span key={topic.id}>{topic.label}</span>)}</div>
            <h3><a href={recordHref(row.kind, row.id)}>{row.title}</a></h3>
            {row.summary && <p>{row.summary}</p>}
            <div className="hub-row-actions">
              <div className="inline-links">{row.sources.map(source =>
                <External key={source.url} url={source.url}>{source.name}</External>)}</div>
              <SaveForReview item={{kind: row.kind, id: row.id, title: row.title, url: row.url}}/>
            </div>
          </li>)}</ol> : <Empty title={!snapshot ? 'Waiting for source coverage' : 'No recent retail items in this view'}>
            {lens !== 'all' && <button className="button" type="button" onClick={() => setLens('all')}>Show all retail</button>}
          </Empty>}
        </Panel>
      </div>
      <div className="hub-column hub-rail">
        <Briefings snapshot={snapshot} period="daily" compact queue/>
        <ReviewQueuePreview/>
      </div>
      <div className="hub-column hub-wider">
        <Panel title="Wider cyber" detail="Public reporting across sectors from the last seven days."
          trailing={<a href="#/feed">Full intelligence feed</a>}>
          {wider.length ? <ol className="hub-stream hub-stream-compact">{wider.map(({lead, sources}) => <li key={lead.id}>
            <p className="hub-meta"><time dateTime={lead.date}>{showDate(lead.date)}</time><span>{lead.kind}</span></p>
            <h3><a href={recordHref('feed', lead.id)}>{lead.title}</a></h3>
            <div className="inline-links">{sources.slice(0, 3).map(source =>
              <External key={source.url} url={source.url}>{source.source}</External>)}</div>
          </li>)}</ol> : <Empty title={snapshot ? 'No recent wider reporting in this snapshot' : 'Waiting for headline coverage'}/>}
        </Panel>
      </div>
    </div>
    <VulnerabilityScan snapshot={snapshot} stack={stack}/>
  </>
}
