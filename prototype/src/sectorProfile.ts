const retailTopics = [
  {id: 'online', label: 'Online trading', functions: ['ecommerce', 'loyalty'], pattern: /\b(?:e[ -]?commerce|online (?:shops?|shopping|stores?|retail)|storefronts?|WordPress|Drupal|TYPO3|Magento|WooCommerce|Shopify)\b/i},
  {id: 'payments', label: 'Payments', functions: ['payments'], pattern: /\b(?:payments?|checkout|payment cards?|point[ -]of[ -]sale|card skimming)\b/i},
  {id: 'stores', label: 'Stores', functions: ['physical_stores'], pattern: /\b(?:supermarkets?|high street|physical stores?|shopfloor)\b/i},
  {id: 'supply', label: 'Suppliers & fulfilment', functions: ['logistics', 'supply_chain'], pattern: /\b(?:retail supply chains?|retail logistics|fulfilment|cold chain|warehous(?:e|es|ing)|couriers?)\b/i},
] as const

export const ukRetail = {
  name: 'UK Retail',
  topics: retailTopics,
  direct: /\b(?:UK|United Kingdom|British|England|Scotland|Wales|Northern Ireland)\b/i,
  relevant: /\b(?:retail(?:ers?|ing)?|supermarkets?|high street)\b/i,
}

type SectorTopic = {id: string; label: string; functions: readonly string[]; pattern: RegExp}

export function sectorTopics<T extends SectorTopic>(profile: {topics: readonly T[]}, title: string, functions: string[] = []) {
  return profile.topics.filter(topic => topic.pattern.test(title) || topic.functions.some(key => functions.includes(key)))
}
