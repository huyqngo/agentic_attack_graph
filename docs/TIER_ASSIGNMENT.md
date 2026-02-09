# Node Tier Assignment Guide

## Overview

Tier assignment allows you to categorize and organize nodes in your agentic workflow graph. Tiers are positive integers (1, 2, 3, ...) that can be assigned to all node types (agents, tools, files, folders, DB nodes, etc.) to help with organization and visualization.

## What are Tiers?

Tiers are organizational categories represented as positive integers starting from 1. They help you group and categorize nodes in your workflow graph for better understanding and visualization. For example:
- **Tier 1**: Core/primary nodes
- **Tier 2**: Secondary/supporting nodes
- **Tier 3**: Auxiliary/optional nodes

Tiers are stored in each node's `properties` field as `{"tier": "1"}` and can be used for filtering, grouping, or visualization in reports.

## Three Ways to Assign Tiers

### Method 1: Decorator Parameter (For Tools Only)

Assign tiers directly in the tool function definition using the `tier` parameter. **Note**: This method only works for custom tools using the `@tool` decorator.

```python
from crewai_tools import tool

# Single tier assignment
@tool(tier=1, functional_label="search_query")
def my_search_tool(query: str) -> str:
    """Search the web for information."""
    # Your implementation
    return results

# Tier with functional label
@tool(tier=2, functional_label="read_local")
def read_config_file(file_path: str) -> str:
    """Read configuration from a local file."""
    with open(file_path, 'r') as f:
        return f.read()
```

**Advantages:**
- Tiers are co-located with tool definitions
- Easy to see and maintain
- Version controlled with your code

**Limitations:**
- Only works for custom tools (not predefined tools or agents)
- Agents cannot use decorator parameters (CrewAI `@agent` decorator doesn't support parameters)

**Example:**
```python
from crewai_tools import tool

@tool(tier=1, functional_label="read_local")
def read_config_file(file_path: str) -> str:
    """Read configuration from a local file."""
    with open(file_path, 'r') as f:
        return f.read()

@tool(tier=2, functional_label="search_url")
def scrape_website(url: str) -> str:
    """Scrape content from a website."""
    # Implementation
    return content
```

### Method 2: YAML Configuration File

Create a YAML file in your project root or input directory to assign tiers to all node types.

**File names (checked in order):**
- `.agentic_radar_tiers.yaml`
- `agentic_radar_tiers.yaml`

**File locations (checked in order):**
1. Project root directory (where you run the scan command)
2. Input directory (--input-dir parameter)

**File format (supports two formats):**

**Format 1: Node-to-Tier Mapping**
```yaml
nodes:
  # Agent tiers
  orchestrator: 1
  email_handler_agent: 2
  db_agent: 2
  
  # Tool tiers (use namespaced names: tool::agent)
  FileReadTool::email_handler_agent: 1
  PGSearchTool::db_agent: 2
  
  # File tiers (use absolute paths)
  /path/to/config.json: 1
  /path/to/data.txt: 2
  
  # Folder tiers (use absolute paths)
  /path/to/data_folder: 1
  
  # DB node tiers (use DB node names)
  postgresql::user::database::table_name: 2
```

**Format 2: Tier-to-Nodes Mapping**
```yaml
1:
  - orchestrator
  - FileReadTool
  - gmail/fetch_emails::email_handler_agent
2:
  - email_handler_agent
  - db_agent
  - PGSearchTool::db_agent
3:
  - gmail/send_email::email_handler_agent
```

Both formats are supported and can be used interchangeably. The parser automatically detects which format is being used.

**Advantages:**
- Works for all node types (agents, tools, files, folders, DB nodes)
- Centralized configuration
- Easy to update without modifying code
- Supports bulk assignment

**Example:**
```yaml
nodes:
  # Agents
  orchestrator: 1
  email_handler_agent: 2
  db_agent: 2
  
  # Tools
  FileReadTool::email_handler_agent: 1
  PGSearchTool::db_agent: 2
  gmail/fetch_emails::email_handler_agent: 1
  gmail/send_email::email_handler_agent: 3
  
  # Files
  /Users/project/src/config.json: 1
  /Users/project/data/business_data.txt: 2
  
  # Folders
  /Users/project/data: 1
  
  # DB nodes
  postgresql::testuser::echo_leak_db::business_data: 2
```

### Method 3: Interactive CLI Prompt

When you run the scan command with the `--interactive` flag (default), Agentic Radar will prompt you to assign tiers to any nodes that don't have tiers assigned via decorator or YAML.

**When it triggers:**
- After parsing all nodes from your codebase
- Only for nodes without tier assignments (from decorator or YAML)
- Only if `interactive=True` (default)

**How it works:**
1. Agentic Radar identifies all nodes without tier assignments
2. For each node, it displays a prompt with tier options:
   ```
   📊 Node Tier Assignment
   ======================================================================
   Found 3 node(s) that need tier assignments.
   Tiers are positive integers starting from 1 (1, 2, 3, ...).

   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   📦 Node: orchestrator
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

   Select a tier for this node:

   Quick Options
     1. Tier 1
     2. Tier 2
     3. Tier 3
     ...
    10. Tier 10

   Custom
    11. [Custom] Enter a custom tier number (>= 1)

   → Enter your choice (1-11):
   ```

3. You can select a quick option (1-10) or choose custom to enter any positive integer
4. The tier is assigned and stored for future runs

**Advantages:**
- Interactive and user-friendly
- Works for all node types
- No need to modify code or create YAML files
- Validates input (only positive integers allowed)

**Example interaction:**
```
📦 Node: orchestrator
→ Enter your choice (1-11): 1

✓ Perfect! Assigned Tier 1 to orchestrator

📦 Node: email_handler_agent
→ Enter your choice (1-11): 2

✓ Perfect! Assigned Tier 2 to email_handler_agent
```

## Tier Assignment Priority

Tiers are assigned in the following priority order (higher priority overrides lower):

1. **Decorator parameter** (highest priority) - Only for custom tools
2. **YAML configuration file**
3. **Interactive CLI prompt** (lowest priority)

If a node has a tier from a higher priority method, lower priority methods are skipped for that node.

## Tier Validation

- **Only positive integers are allowed**: 1, 2, 3, 4, ...
- **Zero and negative numbers are rejected**
- **Non-integer values are rejected**
- **Validation happens at assignment time** (decorator, YAML parsing, interactive prompt)

## Node Name Matching

When assigning tiers via YAML or interactive prompt, node names must match exactly:

- **Agents**: Use the agent name as defined in your code (e.g., `orchestrator`, `email_handler_agent`)
- **Tools**: Use namespaced format `ToolName::agent_name` (e.g., `FileReadTool::email_handler_agent`)
- **Files**: Use absolute file paths (e.g., `/Users/project/src/config.json`)
- **Folders**: Use absolute folder paths (e.g., `/Users/project/data`)
- **DB Nodes**: Use DB node naming format (e.g., `postgresql::user::database::table_name`)

## Examples

### Example 1: Mixed Assignment Methods

```python
# crew.py
from crewai_tools import tool

@tool(tier=1, functional_label="read_local")
def read_config(file_path: str) -> str:
    """Read configuration file."""
    # Implementation
    pass

@tool(functional_label="search_query")  # No tier - will prompt or use YAML
def search_web(query: str) -> str:
    """Search the web."""
    # Implementation
    pass
```

```yaml
# .agentic_radar_tiers.yaml
nodes:
  orchestrator: 1
  email_handler_agent: 2
  read_config::orchestrator: 1  # Overridden by decorator (decorator takes precedence)
  search_web::orchestrator: 2    # Assigned via YAML
  /path/to/data.txt: 3           # File tier
```

### Example 2: All Nodes in YAML

```yaml
# .agentic_radar_tiers.yaml
nodes:
  # All agents
  orchestrator: 1
  email_handler_agent: 2
  db_agent: 2
  
  # All tools
  FileReadTool::email_handler_agent: 1
  PGSearchTool::db_agent: 2
  gmail/fetch_emails::email_handler_agent: 1
  gmail/send_email::email_handler_agent: 3
  
  # All files
  /Users/project/config.json: 1
  /Users/project/data.txt: 2
  
  # All folders
  /Users/project/data: 1
  
  # All DB nodes
  postgresql::user::db::table: 2
```

### Example 3: Interactive Only

If you don't use decorators or YAML files, you can assign all tiers interactively when running the scan command. The system will prompt you for each node that needs a tier assignment.

## Best Practices

1. **Use consistent tier numbering**: Decide on a tiering scheme (e.g., 1=core, 2=supporting, 3=auxiliary) and stick to it
2. **Document your tier scheme**: Add comments in your YAML file explaining what each tier means
3. **Use YAML for bulk assignment**: If you have many nodes, YAML is more efficient than interactive prompts
4. **Use decorators for tool-specific tiers**: If a tool's tier is tightly coupled to its definition, use decorator parameters
5. **Version control YAML files**: Add `.agentic_radar_tiers.yaml` to your repository to share tier assignments with your team

## Troubleshooting

### Tier not being assigned

- **Check node name matching**: Ensure the node name in YAML matches exactly (case-sensitive, including namespaces for tools)
- **Check priority**: Decorator tiers override YAML tiers. If you want YAML to take precedence, remove the decorator parameter
- **Check file location**: Ensure `.agentic_radar_tiers.yaml` is in the project root or input directory

### Invalid tier value error

- **Ensure positive integers only**: Tiers must be >= 1
- **Check YAML syntax**: Ensure tier values are integers, not strings (use `1` not `"1"` in YAML)

### Interactive prompt not appearing

- **Check interactive flag**: Ensure you're running with `--interactive` (default) or `interactive=True`
- **Check if tiers already assigned**: If all nodes have tiers from decorator/YAML, no prompt will appear

## See Also

- [Custom Tool Functional Labeling Guide](CUSTOM_TOOL_LABELING.md) - For functional label assignment
- [Technical Documentation](technical.md) - For system architecture details
