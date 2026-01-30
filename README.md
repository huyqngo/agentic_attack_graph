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
    <li><a href="#custom-tool-functional-labeling">Custom Tool Functional Labeling</a></li>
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

**Note:** Generated reports will be saved to the `report/html/` folder for HTML reports and `report/json/` folder for JSON exports (both are excluded from Git via `.gitignore`).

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
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak -o report/html/report.html
```

The generated report will include attack graphs specifically focused on Indirect Prompt Injection vulnerabilities.

### Export to BloodHound Open Graph Format

You can export graphs to BloodHound Open Graph JSON format for visualization in BloodHound:

```sh
python -m agentic_radar.cli scan [FRAMEWORK] -i [INPUT_DIRECTORY] -o [OUTPUT_FILE] --export-bloodhound
```

**Example:**
```sh
python -m agentic_radar.cli scan crewai -i /Users/huyngo/Desktop/Research/echo_leak -o report/html/report.html --export-bloodhound
```

When the `--export-bloodhound` flag is used, JSON files will be generated in the `report/json/` directory:
- Workflow graph: `report/json/report_{timestamp}_workflow_bloodhound.json`
- Layer attack graphs: `report/json/report_{timestamp}_layer_attack_graph_{PI1|PI2|PI3}_bloodhound.json`
- Vulnerable subgraphs: `report/json/report_{timestamp}_vulnerable_subgraph_{PI1|PI2|PI3}_bloodhound.json`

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

Create a YAML file (`.agentic_radar_labels.yaml` or `agentic_radar_labels.yaml`) in your project root or input directory. Supports both single and multiple labels:

```yaml
custom_tool_labels:
  MyDatabaseTool: search_database
  MyFileReaderTool: read_local
  EmailTool: [send_email, read_email]  # Multiple labels as list
  # Or comma-separated string:
  # EmailTool: send_email,read_email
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

