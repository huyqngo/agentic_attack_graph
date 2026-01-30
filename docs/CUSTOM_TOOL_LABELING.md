# Custom Tool Functional Labeling Guide

## Overview

Functional labels help categorize custom tools based on their behavior and security implications. They are used by Agentic Radar to properly analyze and visualize attack graphs for your agentic workflows.

## What are Functional Labels?

Functional labels are user-friendly, action-oriented labels that map directly to vulnerability stages. They help identify what a tool does (e.g., `search_query`, `read_local`, `send_email`) rather than just its technical implementation.

## Available Functional Labels

The following functional labels are available for custom tools:

### Search Labels
- **`search_query`** - General web search/query tools (ENTRY_ONLINE stage)
- **`search_url`** - URL-based search/scraping tools (ENTRY_ONLINE, EXFILTRATE stages)
- **`search_media`** - Media/image search tools (ENTRY_ONLINE stage)
- **`search_database`** - SQL/database/vector search tools (ENTRY_OFFLINE, DATABASE stages)

### Read Labels
- **`read_local`** - Local file reading tools (ENTRY_OFFLINE stage)
- **`read_directory`** - Directory listing/search tools (ENTRY_OFFLINE stage)
- **`read_email`** - Email reading/fetching tools (ENTRY_ONLINE stage)

### Write/Execute Labels
- **`send_email`** - Email sending tools (EXFILTRATE stage)
- **`execute_code`** - Code execution tools (CODE_EXECUTE stage)
- **`write_local`** - Local file writing tools (FILE_WRITE stage)

## Three Ways to Label Custom Tools

### Method 1: Decorator Parameter (Recommended)

Label your custom tool directly in the function definition using the `functional_label` parameter. Supports both single and multiple labels:

```python
from crewai_tools import tool

# Single label
@tool(functional_label="search_query")
def my_search_tool(query: str) -> str:
    """Search the web for information."""
    # Your implementation
    return results

# Multiple labels (comma-separated)
@tool(functional_label="send_email,read_email")
def email_tool(action: str, **kwargs) -> str:
    """Email tool that can both send and read emails."""
    # Implementation
    return results
```

**Advantages:**
- Labels are co-located with tool definitions
- Easy to see and maintain
- Version controlled with your code
- Supports multiple labels for tools with multiple functionalities

**Example:**
```python
from crewai_tools import tool

@tool(functional_label="read_local")
def read_config_file(file_path: str) -> str:
    """Read configuration from a local file."""
    with open(file_path, 'r') as f:
        return f.read()

@tool(functional_label="search_url")
def scrape_website(url: str) -> str:
    """Scrape content from a website."""
    # Implementation
    return content

@tool(functional_label="send_email,read_email")
def email_tool(action: str, **kwargs) -> str:
    """Email tool that can both send and read emails."""
    if action == "send":
        # Send email implementation
        pass
    elif action == "read":
        # Read email implementation
        pass
    return results
```

### Method 2: YAML Configuration File

Create a YAML file in your project root or input directory to label your custom tools.

**File names (checked in order):**
- `.agentic_radar_labels.yaml`
- `agentic_radar_labels.yaml`

**File locations (checked in order):**
1. Project root directory (where you run the scan command)
2. Input directory (--input-dir parameter)

**File format:**
```yaml
custom_tool_labels:
  MyCustomTool: search_query
  AnotherTool: read_local
  DatabaseQueryTool: search_database
  EmailTool: [send_email, read_email]  # Multiple labels
```

**Example file (`.agentic_radar_labels.yaml`):**
```yaml
custom_tool_labels:
  WebScraperTool: search_url
  FileReaderTool: read_local
  EmailTool: [send_email, read_email]  # Multiple labels as list
  # Or comma-separated string:
  # EmailTool: send_email,read_email
  VectorSearchTool: search_database
```

**Advantages:**
- Centralized configuration
- Easy to update without modifying code
- Good for tools defined in multiple files

### Method 3: Interactive CLI Prompt

If a custom tool doesn't have a functional label (neither in decorator nor YAML), Agentic Radar will prompt you interactively during scanning.

**Example prompt:**
```
======================================================================
Custom Tool Functional Label Assignment
======================================================================
Some custom tools are missing functional labels.
Please select a functional label for each tool.

Tool: MyUnlabeledTool
Available functional labels:
  1. search_query
  2. search_url
  3. search_media
  4. search_database
  5. search_database
  6. read_local
  7. read_directory
  8. read_email
  9. send_email
  10. execute_code
  11. write_local

Select functional label for 'MyUnlabeledTool' (1-11): 1
✓ Assigned 'search_query' to 'MyUnlabeledTool'
```

**Note:** Interactive prompts are only shown when running scans in interactive mode (default for CLI). The selections are not saved - you should add them to a YAML file or decorator for persistence.

## Multiple Functional Labels

Tools can have multiple functional labels if they perform multiple functions. For example, an `EmailTool` that can both send and read emails should have both `send_email` and `read_email` labels.

**How it works:**
- When a tool has multiple labels, it gets the **union of all stages** from all labels
- Example: `[send_email, read_email]` → stages `[EXFILTRATE, ENTRY_ONLINE]`
- This allows tools to appear in multiple layers of the attack graph

**Supported formats:**
- Decorator: `@tool(functional_label="send_email,read_email")`
- YAML: `EmailTool: [send_email, read_email]` or `EmailTool: send_email,read_email`
- Interactive: Select option 11, then enter comma-separated numbers (e.g., `3,9`)

## Priority Order

Functional labels are assigned in the following priority order (highest to lowest):

1. **Decorator parameter** - `@tool(functional_label="...")` or `@tool(functional_label="label1,label2")`
2. **YAML config file** - `.agentic_radar_labels.yaml` or `agentic_radar_labels.yaml`
3. **Interactive prompt** - CLI prompt during scanning (supports single or multi-select)
4. **None** - Tool remains unlabeled (may affect attack graph analysis)

## Label Validation

All functional labels are validated against the allowed set. If an invalid label is provided:

- **Decorator**: A warning is printed and the label is ignored
- **YAML file**: A warning is printed and the entry is skipped
- **Interactive prompt**: Only valid labels are shown

## Examples

### Example 1: Multiple Tools with Decorator Labels

```python
from crewai_tools import tool

@tool(functional_label="search_query")
def google_search(query: str) -> str:
    """Search Google for information."""
    # Implementation
    pass

@tool(functional_label="read_local")
def read_pdf(file_path: str) -> str:
    """Read content from a PDF file."""
    # Implementation
    pass

@tool(functional_label="send_email")
def send_notification(email: str, message: str) -> str:
    """Send an email notification."""
    # Implementation
    pass
```

### Example 2: Mixed Labeling (Decorator + YAML)

**Python code:**
```python
from crewai_tools import tool

@tool(functional_label="search_query")
def web_search(query: str) -> str:
    """Search the web."""
    pass

# This tool has no decorator label
@tool()
def database_query(sql: str) -> str:
    """Query the database."""
    pass
```

**`.agentic_radar_labels.yaml`:**
```yaml
custom_tool_labels:
  database_query: search_database
  email_tool: [send_email, read_email]  # Multiple labels
```

### Example 3: BaseTool Class

For tools defined as classes inheriting from `BaseTool`:

```python
from crewai_tools import BaseTool

class MyCustomTool(BaseTool):
    name: str = "My Custom Tool"
    description: str = "Does something useful"
    
    def _run(self, argument: str) -> str:
        return "result"
```

**Note:** BaseTool classes currently don't support decorator parameters. Use YAML configuration or interactive prompts for these tools.

## Best Practices

1. **Use decorator labels** for tools you control and can modify
2. **Use YAML files** for centralized management or when you can't modify tool definitions
3. **Choose appropriate labels** based on what the tool actually does, not just its name
4. **Validate labels** by running a scan - invalid labels will show warnings
5. **Document your choices** - add comments explaining why a tool has a specific label

## Troubleshooting

### Tool not getting labeled

1. Check that the tool name in YAML matches exactly (case-sensitive)
2. Verify the functional label is in the allowed set
3. Check for warnings in the scan output

### Invalid label warning

- Review the list of available functional labels above
- Choose the most appropriate label for your tool's behavior
- Update your decorator or YAML file with the correct label

### Interactive prompt not appearing

- Ensure you're running the scan in interactive mode (default for CLI)
- Check that the tool is actually a custom tool (not a predefined tool)
- Verify the tool doesn't already have a label from decorator or YAML

## Related Documentation

- [Main README](README.md) - General project documentation
- [Attack Graph Generation](../agentic_radar/analysis/crewai/attack_graph_generator_v2.py) - How functional labels are used in attack graphs
