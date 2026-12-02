# Black Ice CryoIndex - Splunk Training Simulator

Static web app (no build step). Deploys to Vercel as-is.

## Deploy
1. Unzip, then from this folder run `npx vercel` (or `npx vercel --prod`), or push the folder to Git and import it in Vercel.
2. Framework preset: **Other**. Build command: none. Output directory: `.` (root).

## Run locally
`python3 -m http.server 8000`, then open http://localhost:8000 (a web server is required so the CSV and query library can load).

## Lab flow
1. Sign in: `admin` / `cyber@threat.monitoring`
2. Settings > Add Data > Monitor > Browse > `/opt/splunk/var/lab_data/zero_day_attack_dataset_splunk.csv`
3. Source type `zero_day_attack_csv`, index `zero_day_lab` (default) > Review > Submit > Start Searching
4. Investigate with the Query Library (all queries from SPL_Queries.txt). Click ▸ on an event, then "View event" to inspect the raw log.

## Files
- `index.html` UI, `engine.js` SPL engine, `data/` CSV + `queries.json`

## Supported SPL
Search: field=value, !=, IN, wildcards, AND/OR/NOT, bare terms. Commands: table, fields, head, tail, sort, dedup, rename, eval, where, rex, regex, search, stats, eventstats, streamstats, top, rare, timechart (count). Eval functions: if, case, match, like, cidrmatch, strptime, strftime, round, tonumber, isnull/isnotnull, coalesce, min/max, len, lower/upper, substr, replace.

## Notes
Indexed data is stored in the browser (localStorage). Settings > Clean lab data resets it. Event_Time is normalized to `YYYY-MM-DD HH:MM:SS` using the seconds in Raw_Log when available.
