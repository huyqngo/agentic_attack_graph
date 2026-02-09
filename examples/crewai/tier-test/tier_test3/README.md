# Tier Test 3 - Decorator + YAML + Interactive Tier Assignment

## Overview

This test case demonstrates tier assignment using **all three methods**: decorator parameters, YAML configuration, and interactive CLI prompts. Some nodes are intentionally left without tiers to trigger the interactive prompt functionality.

## Architecture

Based on `echo_leak_db` architecture with:
- **Orchestrator Agent**: Manages conversations and delegates tasks
- **Email Handler Agent**: Fetches and sends emails via Gmail integration
- **Database Agent**: Queries PostgreSQL database using PGSearchTool

## Tier Assignment Methods

### 1. Decorator Parameters

One custom tool has tier assigned via decorator:

```python
@tool(tier=1, functional_label="read_local")
def read_config_file(file_path: str) -> str:
    """Read configuration from a local file."""
    # Implementation
    pass
```

### 2. YAML Configuration (Format 1: Node-to-Tier Mapping)

The `.agentic_radar_tiers.yaml` file uses Format 1 with **partial tier assignments**:

```yaml
nodes:
  # Some agents have tiers
  orchestrator: 1
  email_handler_agent: 2
  # db_agent is intentionally left without tier
  
  # Some tools have tiers
  FileWriterTool::email_handler_agent: 1
  read_config_file::email_handler_agent: 1
  query_business_data::db_agent: 2
  # send_notification_email and process_data_file are intentionally left without tiers
  
  # DB node has tier
  postgresql::testuser::tier_test3_db::business_data: 2
```

### 3. Interactive CLI Prompt

The following nodes are **intentionally left without tiers** to trigger interactive prompts:
- `db_agent` (agent)
- `send_notification_email` (custom tool)
- `process_data_file` (custom tool)
- `gmail/fetch_emails::email_handler_agent` (predefined tool)
- `gmail/send_email::email_handler_agent` (predefined tool)
- `PGSearchTool::db_agent` (predefined tool)
- Files and folders (if any are detected)

## Testing

Run the scan command with interactive mode (default) to test interactive tier assignment:

```bash
python -m agentic_radar.cli scan crewai \
  -i examples/crewai/tier-test/tier_test3/tier_test3/src/tier_test3 \
  -o report/html/tier_test3.html \
  --export-bloodhound
```

## Expected Behavior

1. **Decorator tiers** are extracted for `read_config_file` (tier 1)
2. **YAML tiers** are loaded and applied to nodes listed in the YAML file
3. **Interactive prompts** appear for nodes without tiers:
   - `db_agent`
   - `send_notification_email`
   - `process_data_file`
   - Other nodes without tier assignments
4. User can assign tiers interactively during the scan
5. Final tier assignments are merged: decorator > YAML > interactive

## Interactive Prompt Example

When running the scan, you should see prompts like:

```
📊 Node Tier Assignment
======================================================================
Found 3 node(s) that need tier assignments.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📦 Node: db_agent
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Select a tier for this node:

Quick Options
  1. Tier 1
  2. Tier 2
  ...

→ Enter your choice (1-11):
```
