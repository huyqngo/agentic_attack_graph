# Tier Test 2 - YAML-Only Tier Assignment

## Overview

This test case demonstrates tier assignment using **YAML configuration only**. All nodes (agents, tools, files, folders, DB nodes) have tiers assigned via YAML file using **Format 2: Tier-to-Nodes Mapping**.

## Architecture

Based on `echo_leak_db` architecture with:
- **Orchestrator Agent**: Manages conversations and delegates tasks
- **Email Handler Agent**: Fetches and sends emails via Gmail integration
- **Database Agent**: Queries PostgreSQL database using PGSearchTool

## Tier Assignment Method

### YAML Configuration (Format 2: Tier-to-Nodes Mapping)

The `.agentic_radar_tiers.yaml` file uses the alternative format where tiers are keys:

```yaml
1:
  - orchestrator
  - FileWriterTool
  - read_config_file
  - gmail/fetch_emails::email_handler_agent

2:
  - email_handler_agent
  - db_agent
  - PGSearchTool::db_agent
  - query_business_data
  - postgresql::testuser::tier_test2_db::business_data

3:
  - gmail/send_email::email_handler_agent
  - send_notification_email
```

### Tools with Tier Assignments

- `read_config_file`: Tier 1 (via YAML)
- `query_business_data`: Tier 2 (via YAML)
- `send_notification_email`: Tier 3 (via YAML)

### All Nodes with Tiers

- **Agents**: orchestrator (1), email_handler_agent (2), db_agent (2)
- **Tools**: All tools have tiers assigned via YAML
- **DB Nodes**: postgresql::testuser::tier_test2_db::business_data (2)

## Testing

Run the scan command to verify YAML tier assignment:

```bash
python -m agentic_radar.cli scan crewai \
  -i examples/crewai/tier-test/tier_test2/tier_test2/src/tier_test2 \
  -o report/html/tier_test2.html \
  --export-bloodhound
```

## Expected Behavior

- All nodes have their tiers assigned via YAML configuration file
- No decorator tiers are used (only functional labels remain in decorators)
- No interactive prompts should appear (all nodes have tiers assigned via YAML)
- The YAML file uses Format 2 (tier-to-nodes mapping)
