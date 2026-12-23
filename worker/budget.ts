/** What the AI and lookup features may use in a day. */

/** US dollars for all AI reviews together. */
export const DAILY_BUDGET = 5;
/** The hourly job stops here, which leaves the rest for visitors. */
export const JOB_BUDGET = 3;
/** AI reviews one network's scans may start in a day. Scans past that still work, without a new review. */
export const REVIEWS_EACH = 6;
/** Address checks one network may start. */
export const CHECKS_EACH = 60;
/** Lookups at each service with a quota, kept below what the plans allow. */
export const QUOTAS = { virustotal: 250, abuseipdb: 800, shodan: 80 };
/** Chrome name searches one visitor can make in a day. A broad one reads tens of thousands of database rows. */
export const SEARCHES_EACH = 300;
