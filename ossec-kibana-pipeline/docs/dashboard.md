# Building the dashboard

I build the dashboard in Kibana Lens instead of shipping an exported `.ndjson`. Exports tie you to one Kibana version, and the panels take about 15 minutes to build by hand. Once it's built, export it from **Stack Management → Saved Objects** and commit the export under `kibana/` for your version.

## Data view

- Name: `ossec-alerts-*`
- Timestamp field: `@timestamp`

## Panels

| # | Panel | Lens type | Config |
|---|---|---|---|
| 1 | Alerts over time by severity | Bar (stacked) | X: `@timestamp` (auto interval), Breakdown: `severity` |
| 2 | High / critical count | Metric | Count, filter `level >= 10` |
| 3 | Top rules | Table | Rows: `rule_id`, `description.keyword` (top 15), Metric: count |
| 4 | Top agents | Bar (horizontal) | Y: `agent` (top 10), X: count |
| 5 | Source IPs by country | Map (Maps app) | Documents layer on `src_geo.location`, or choropleth on `src_geo.country_iso_code` |
| 6 | Top source IPs | Table | Rows: `src_ip` (top 20), Metric: count, unique count of `agent` |
| 7 | Authentication failures | Line | Filter `groups : authentication_failed or groups : authentication_failures`, X: `@timestamp` |
| 8 | File integrity changes | Table | Filter `groups : syscheck`, Rows: `agent`, `full_log` (top 20) |
| 9 | Users targeted | Tag cloud / table | Rows: `user` (top 20), filter `groups : authentication_failed` |

## Saved searches worth keeping

- `level >= 12`: anything critical
- `groups : syscheck and full_log : "/etc/"`: config changes on Linux hosts
- `groups : authentication_success and src_geo.country_iso_code : * and not src_geo.country_iso_code : (XX or YY)`: logins from unexpected countries (replace XX/YY with the countries you operate in)

## Alerting

If you're on a licence with Kibana alerting, add an Elasticsearch query rule on `level >= 10` grouped by `agent`, checked every 5 minutes, with a Slack or email connector.
