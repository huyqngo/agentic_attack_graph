# Tier Test 1 - YAML-Only Tier Assignment

## Overview

This test case demonstrates tier assignment using **YAML configuration only**. All custom tools have their tiers assigned via the `.agentic_radar_tiers.yaml` file using Format 2 (Tier-to-Nodes Mapping).

## Architecture

Based on `echo_leak_db` architecture with:
- **Orchestrator Agent**: Manages conversations and delegates tasks
- **Email Handler Agent**: Fetches and sends emails via Gmail integration
- **Database Agent**: Queries PostgreSQL database using PGSearchTool

## Tier Assignment Method

### YAML Configuration (Format 2: Tier-to-Nodes Mapping)

The `.agentic_radar_tiers.yaml` file uses Format 2 where tiers are keys:

```yaml
1:
  - read_config_file
  - send_notification_email

2:
  - query_business_data
```

### Tools with Tier Assignments

- `read_config_file`: Tier 1 (via YAML)
- `query_business_data`: Tier 2 (via YAML)
- `send_notification_email`: Tier 1 (via YAML)

### Nodes Without Tiers

The following nodes do NOT have tier assignments and will remain without tiers:
- Agents (orchestrator, email_handler_agent, db_agent)
- Predefined tools (FileWriterTool, PGSearchTool, gmail tools)
- Files and folders
- DB nodes

## Testing

Run the scan command to verify YAML tier assignment:

```bash
python -m agentic_radar.cli scan crewai \
  -i examples/crewai/tier-test/tier_test1/tier_test1/src/tier_test1 \
  -o report/html/tier_test1.html \
  --export-bloodhound
```

## Expected Behavior

- Custom tools have their tiers assigned via YAML configuration file
- No decorator tiers are used (only functional labels remain in decorators)
- No interactive prompts should appear (all custom tool tiers are assigned via YAML)
- Other nodes (agents, predefined tools, files, folders, DB nodes) will not have tiers assigned
