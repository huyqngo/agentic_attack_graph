<div align="center">

  <h1>Agentic Attack Graph</h1>
  
  <p>
    This project extends <a href="https://github.com/splx-ai/agentic-radar">agentic-radar</a> by mapping out the attack graph for Indirect Prompt Injection.
  </p>
  
  
</div>

<!-- TABLE OF CONTENTS -->
<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#description-">Description</a>
    </li>
    <li>
      <a href="#dev-mode-">Dev Mode</a>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#report-organization-with---name">Report Organization with --name</a></li>
    <li><a href="#custom-tool-functional-labeling">Custom Tool Functional Labeling</a></li>
    <li><a href="#node-tier-assignment">Node Tier Assignment</a></li>
    <li><a href="#bloodhound-setup">BloodHound Setup</a></li>
  </ol>
</details>

## Description 📝

**Agentic Attack Graph** extends [agentic-radar](https://github.com/splx-ai/agentic-radar) by mapping out the attack graph for **Indirect Prompt Injection**. This project provides enhanced security analysis capabilities specifically focused on identifying and visualizing indirect prompt injection vulnerabilities in agentic workflows.

**An example attack graph for CrewAI MAS vulnerable with [Echoleak-like](https://nvd.nist.gov/vuln/detail/cve-2025-32711) attack:**

![Example Attack Graph](docs/opengraph.png)

## Dev Mode 🛠️

For local development, you can install the project in editable mode:

**Prerequisites:**
- Python 3.11 or higher (recommended)
- pip

**Installation Steps:**

1. Create a virtual environment:
```sh
python3 -m venv env
```

2. Activate the virtual environment:
```sh
# On macOS/Linux:
source env/bin/activate

# On Windows:
env\Scripts\activate
```

3. Install the project in editable mode:
```sh
pip install -e .
```

4. Run a scan:
```sh
python -m agentic_radar.cli scan crewai -i /path/to/your/project
```

**Example:**
```sh
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak
```

**Note:** Generated reports are saved to `report/{name}/html/` and `report/{name}/json/` (or `report/default/` when `--name` is not specified). These folders are excluded from Git via `.gitignore`.

## Usage

Scan code for agentic workflows and generate an attack graph report:

```sh
python -m agentic_radar.cli scan [FRAMEWORK] -i [INPUT_DIRECTORY] -o [OUTPUT_FILE]
```

**Supported Frameworks:**
- `langgraph`
- `crewai`
- `n8n`
- `openai-agents`
- `autogen`

**Example:**
```sh
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak -o report.html --name echo_leak
```

The generated report will include attack graphs specifically focused on Indirect Prompt Injection vulnerabilities.

### Report Organization with --name

Use the `--name` (or `-n`) option to organize reports into project-specific folders:

```sh
python -m agentic_radar.cli scan [FRAMEWORK] -i [INPUT_DIRECTORY] -o [OUTPUT_FILE] --name [PROJECT_NAME]
```

**Output structure:**
- With `--name tier_test2`: Reports are saved to `report/tier_test2/html/` and `report/tier_test2/json/`
- Without `--name`: Reports are saved to `report/default/html/` and `report/default/json/` (fallback)

**Example:**
```sh
python -m agentic_radar.cli scan crewai \
  -i examples/crewai/tier-test/tier_test2/tier_test2/src/tier_test2 \
  -o tier_test2.html \
  --name tier_test2 \
  --export-bloodhound
```

This creates:
```
report/tier_test2/
  html/
    tier_test2.html
    tier_test2_layer_attack_graph_PI1.html
    tier_test2_vulnerable_subgraph_PI1.html
    ...
  json/
    tier_test2_workflow_bloodhound.json
    tier_test2_layer_attack_graph_PI1_bloodhound.json
    ...
```

**Environment variable:** `AGENTIC_RADAR_REPORT_NAME` can be set instead of using `--name`.

### Export to BloodHound Open Graph Format

You can export graphs to BloodHound Open Graph JSON format for visualization in BloodHound:

```sh
python -m agentic_radar.cli scan [FRAMEWORK] -i [INPUT_DIRECTORY] -o [OUTPUT_FILE] --export-bloodhound
```

**Example:**
```sh
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak -o report.html --name echo_leak --export-bloodhound
```

When the `--export-bloodhound` flag is used, JSON files are generated in `report/{name}/json/` (or `report/default/json/`):
- Workflow graph: `{name}_workflow_bloodhound.json`
- Layer attack graphs: `{name}_layer_attack_graph_{PI1|PI2|PI3}_bloodhound.json`
- Vulnerable subgraphs: `{name}_vulnerable_subgraph_{PI1|PI2|PI3}_bloodhound.json`

These JSON files can be imported into BloodHound for visualization and analysis.

### Custom Tool Functional Labeling

Agentic Radar supports custom tools in CrewAI workflows. To properly analyze custom tools, you need to assign them **functional labels** that describe what the tool does. Functional labels help categorize tools based on their behavior and security implications.

#### Available Functional Labels

**Search Labels:**
- `search_query` - General web search/query tools (ENTRY_ONLINE stage)
- `search_url` - URL-based search/scraping tools (ENTRY_ONLINE, EXFILTRATE stages)
- `search_media` - Media/image search tools (ENTRY_ONLINE stage)
- `search_database` - SQL/database/vector search tools (ENTRY_OFFLINE, DATABASE stages)

**Read Labels:**
- `read_local` - Local file reading tools (ENTRY_OFFLINE stage)
- `read_directory` - Directory listing/search tools (ENTRY_OFFLINE stage)
- `read_email` - Email reading/fetching tools (ENTRY_ONLINE stage)

**Write/Execute Labels:**
- `send_email` - Email sending tools (EXFILTRATE stage)
- `execute_code` - Code execution tools (CODE_EXECUTE stage)
- `write_local` - Local file writing tools (FILE_WRITE stage)

#### Three Ways to Label Custom Tools

**Method 1: Decorator Parameter (Recommended)**

Label your custom tool directly in the function definition. Supports both single and multiple labels:

```python
from crewai_tools import tool

# Single label
@tool(functional_label="search_database")
def my_database_tool(query: str) -> str:
    """Query the database for information."""
    return results

# Multiple labels (comma-separated)
@tool(functional_label="send_email,read_email")
def email_tool(action: str, **kwargs) -> str:
    """Email tool that can both send and read emails."""
    return results
```

**Method 2: YAML Configuration File**

Create a YAML file in your project root or input directory. The file can be named either:
- `.agentic_radar_labels.yaml` (hidden file, recommended)
- `agentic_radar_labels.yaml` (visible file)

**File Location Priority:**
1. Project root directory (where you run the scan command)
2. Input directory (specified with `-i` flag)

If both locations have the file, the project root file takes precedence.

**YAML Format:**
The YAML file supports both single and multiple functional labels. Multiple labels can be specified as:
- A list: `[label1, label2]`
- A comma-separated string: `"label1,label2"`

```yaml
custom_tool_labels:
  # Single label (string)
  MyDatabaseTool: search_database
  MyFileReaderTool: read_local
  
  # Multiple labels as list (recommended)
  EmailTool: [send_email, read_email]
  
  # Multiple labels as comma-separated string (alternative)
  MultiPurposeTool: "search_query,read_local"
  
  # Example with real tool names
  CustomSearchTool: search_query
  FileProcessorTool: [read_local, write_local]
```

**Method 3: Interactive CLI Prompt**

If a custom tool doesn't have a functional label, Agentic Radar will prompt you interactively during scanning. You can:
- Select a single label (options 1-10)
- Select option 11 for multi-select mode, then enter comma-separated numbers (e.g., `1,2,3`)

**Priority Order:**
1. Decorator parameter (highest priority)
2. YAML config file
3. Interactive prompt
4. None (tool remains unlabeled)

**Multiple Labels:**
Tools can have multiple functional labels (e.g., `EmailTool` with both `send_email` and `read_email`). The tool will be assigned the union of all stages from all labels. For example, `[send_email, read_email]` results in stages `[EXFILTRATE, ENTRY_ONLINE]`.

For more details and examples, see the [Custom Tool Labeling Guide](docs/CUSTOM_TOOL_LABELING.md).

### Node Tier Assignment

Agentic Radar supports **tier assignment** for all node types (agents, tools, files, folders, DB nodes) to help organize and categorize nodes in your workflow graph. Tiers are positive integers (1, 2, 3, ...) stored in each node's `properties` field.

#### Three Ways to Assign Tiers

**Method 1: Decorator Parameter (For Tools Only)**

Assign tiers directly in the tool function definition. **Note**: This only works for custom tools using the `@tool` decorator.

```python
from crewai_tools import tool

@tool(tier=1, functional_label="search_query")
def my_search_tool(query: str) -> str:
    """Search the web for information."""
    return results
```

**Method 2: YAML Configuration File**

Create a YAML file in your project root or input directory. The file can be named either:
- `.agentic_radar_tiers.yaml` (hidden file, recommended)
- `agentic_radar_tiers.yaml` (visible file)

**File Location Priority:**
1. Project root directory (where you run the scan command)
2. Input directory (specified with `-i` flag)

If both locations have the file, the project root file takes precedence.

**Two YAML Formats Supported:**

**Format 1: Node-to-Tier Mapping** (Recommended for small projects)
Maps each node directly to its tier value. Useful when you have a small number of nodes or want explicit control.

```yaml
nodes:
  # Agents (use agent name as defined in your code)
  orchestrator: 1
  email_handler_agent: 2
  db_agent: 3
  
  # Tools (use namespaced format: ToolName::agent_name)
  FileReadTool::email_handler_agent: 1
  PGSearchTool::db_agent: 2
  gmail/fetch_emails::email_handler_agent: 1
  gmail/send_email::email_handler_agent: 3
  
  # Files (use absolute file paths)
  /Users/username/project/config.json: 1
  /Users/username/project/data/output.txt: 2
  
  # Folders (use absolute directory paths)
  /Users/username/project/data: 1
  /Users/username/project/logs: 2
  
  # DB nodes (use format: scheme::user::database or scheme::user::database::table)
  postgresql::testuser::echo_leak_db: 2
  postgresql::testuser::echo_leak_db::business_data: 2
```

**Format 2: Tier-to-Nodes Mapping** (Recommended for large projects)
Groups nodes by tier. Useful when you have many nodes and want to organize them by tier level.

```yaml
# Tier 1: Entry points and initial processing
1:
  - orchestrator
  - FileReadTool
  - gmail/fetch_emails::email_handler_agent
  - /Users/username/project/config.json

# Tier 2: Database and intermediate processing
2:
  - email_handler_agent
  - db_agent
  - PGSearchTool::db_agent
  - postgresql::testuser::echo_leak_db::business_data

# Tier 3: Output and exfiltration
3:
  - gmail/send_email::email_handler_agent
  - /Users/username/project/data/output.txt
```

**Node Name Format Guidelines:**
- **Agents**: Use the exact agent name as defined in your code (e.g., `orchestrator`, `email_handler_agent`)
- **Tools**: Use namespaced format `ToolName::agent_name` (e.g., `PGSearchTool::db_agent`)
- **Files**: Use absolute file paths (e.g., `/path/to/file.txt`)
- **Folders**: Use absolute directory paths (e.g., `/path/to/directory`)
- **DB Nodes**: Use format `scheme::user::database` or `scheme::user::database::table` (e.g., `postgresql::testuser::mydb::table1`)

**Method 3: Interactive CLI Prompt**

When you run the scan command, Agentic Radar will prompt you to assign tiers to any nodes that don't have tiers assigned via decorator or YAML. The interactive prompt shows numbered tier options (1-10) and allows custom tier input.

**Priority Order:**
1. Decorator parameter (highest priority, tools only)
2. YAML config file
3. Interactive prompt (lowest priority)

**Tier Validation:**
- Only positive integers are allowed (1, 2, 3, ...)
- Zero and negative numbers are rejected
- Validation happens at assignment time

For more details and examples, see the [Tier Assignment Guide](docs/TIER_ASSIGNMENT.md).

### BloodHound Setup

To visualize custom node types (Agent, Tool, CustomTool, MCPServer, File, Folder, etc.) with proper icons in BloodHound, you need to register the custom icons first.

**Prerequisites:**
- BloodHound CE running (e.g., via Docker at `http://localhost:8080`). See the [BloodHound Community Edition Quickstart](https://bloodhound.specterops.io/get-started/quickstart/community-edition-quickstart) guide for installation instructions.
- API token ID and token key from BloodHound

**Getting API Tokens:**

BloodHound uses signed request authentication, which requires two values:

1. Log into BloodHound (`http://localhost:8080`)
2. Go to **Settings** → **Administration** → **Manage Clients**
3. Click **Generate Token**
4. You will receive two values:
   - **Token ID** (e.g., `653e<REACTED>9228`) 
   - **Token Key** (e.g., `jzXIC<REACTED>w==`)

**Registering Custom Icons:**

Run the setup script to register custom icons using signed request authentication:

```sh
# Using environment variables (recommended for security)
export BLOODHOUND_TOKEN_ID="your_token_id_here"
export BLOODHOUND_TOKEN_KEY="your_token_key_here"
export BLOODHOUND_URL="http://localhost:8080"
python setup_bloodhound.py
```

Or with command-line arguments:

```sh
python setup_bloodhound.py \
    --url http://localhost:8080 \
    --token-id your_token_id \
    --token-key your_token_key
```

