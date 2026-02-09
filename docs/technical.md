# Technical Architecture

This document outlines the high-level technical architecture for Agentic Attack Graph, a Python-based security analysis tool for identifying and visualizing indirect prompt injection vulnerabilities in agentic workflows.

## Overview

Agentic Attack Graph extends [agentic-radar](https://github.com/splx-ai/agentic-radar) by mapping attack graphs for Indirect Prompt Injection. The system performs static analysis on agentic workflow code to identify potential attack paths through entry points, database pivots, and exfiltration stages.

## Technology Stack

- **Language**: Python 3.9+
- **CLI Framework**: Typer
- **Data Models**: Pydantic v2
- **Static Analysis**: Python AST (Abstract Syntax Tree)
- **Template Engine**: Jinja2
- **Configuration**: YAML, JSON
- **UI Libraries**: Rich (for interactive prompts)

## Core Architecture

The system follows a modular architecture with the following high-level flow:

```
CLI → Framework Analyzers → Parsing → Graph Enumeration → Attack Graph Generation → Reports
```

### 1. CLI Module

The entry point (`agentic_radar/cli.py`) uses Typer to provide a command-line interface:

```python
@app.command("scan")
def scan(
    framework: AgenticFramework,
    input_directory: str,
    output_file: str,
    export_bloodhound: bool = False
):
    # Selects appropriate analyzer and orchestrates the workflow
```

**Supported Frameworks:**
- CrewAI
- LangGraph
- n8n
- OpenAI Agents
- AutoGen

### 2. Framework Analyzers

Each framework has a dedicated analyzer that implements the `Analyzer` interface:

```python
class Analyzer(abc.ABC):
    def analyze(self, root_directory: str) -> GraphDefinition:
        raise NotImplementedError()
```

Analyzers parse framework-specific code structures and convert them into a unified `GraphDefinition` format.

### 3. Parsing Layer

The parsing layer uses AST-based static analysis to extract:

- **Agents**: Agent definitions, configurations, and system prompts
- **Tools**: Predefined and custom tools with their configurations
- **Tasks**: Task definitions and agent assignments
- **Crews**: Workflow orchestration and process types
- **Database Connections**: Database tool instantiations and connection parameters
- **File/Folder References**: File paths from tools like RagTool and FileWriterTool

**Custom Tool Labeling:**
Tools can be labeled via three methods:
1. **Decorator**: `@tool(functional_label="search_database")`
2. **YAML Config**: `.agentic_radar_labels.yaml` file
3. **Interactive CLI**: Prompt during scanning for unlabeled tools

**Node Tier Assignment:**
All node types (agents, tools, files, folders, DB nodes) can be assigned tiers (positive integers) via three methods:
1. **Decorator**: `@tool(tier=1)` (tools only)
2. **YAML Config**: `.agentic_radar_tiers.yaml` file with `nodes:` section
3. **Interactive CLI**: Prompt during scanning for nodes without tiers

Tiers are stored in `NodeDefinition.properties["tier"]` as strings (since properties is `Dict[str, str]`). The tier assignment process:
- Loads YAML tiers from `.agentic_radar_tiers.yaml`
- Extracts decorator tiers from custom tool definitions
- Merges tiers (decorator > YAML > interactive priority)
- Prompts interactively for missing tiers if `interactive=True`
- Stores tier in node description as `TIER:1` during graph construction
- Extracts tier from description in `graph_converter.py` and stores in `properties["tier"]`

### 4. Graph Enumeration

The graph enumerator (`graph_enumerator.py`) performs BFS traversal to build the complete workflow graph:

- Enumerates agent-tool relationships
- Detects file and database associations
- Creates namespaced tool nodes (`ToolName::AgentName`)
- Handles nested tool dependencies

### 5. Graph Conversion

Framework-specific graph structures are converted to the unified `GraphDefinition` format using Pydantic models.

### 6. Attack Graph Generator (CrewAI Only)

The attack graph generator creates layer-based attack graphs for three attack types:

- **PI1**: Entry → Database → Exfiltration (3 layers)
- **PI2**: Entry → Code Execute (2 layers)
- **PI3**: Entry → File Write (2 layers)

**Generation Process:**

1. **Load Functional Labels**: Loads tool-to-functional-label mappings from `tool_functional_labels.json`

2. **Create Fine-grained Nodes**: Creates detailed nodes like `ToolName::AgentName::FileOrDB` with file and database associations

3. **Get Layer Mapping**: Determines layer structure based on attack type (PI1: 3 layers, PI2/PI3: 2 layers)

4. **Functional Label Mapper**: Extracts functional labels from node descriptions or predefined mappings, with dynamic tool detection for URL-based tools

5. **Label → Stage Mapping**: Converts functional labels to vulnerability stages using `functional_stage_labels.json`
   - Flow: `Tool → Functional Label → Vulnerability Stage → Layer Assignment`

6. **Assign Nodes to Layers**: Assigns fine-grained nodes to appropriate layers based on their stages (nodes can appear in multiple layers)

7. **Build Layer Graph**: Creates the layer attack graph with inter-layer edges connecting nodes between consecutive layers

8. **Check Layer Reachability**: Validates that a path exists from the first layer to the final layer using BFS traversal

9. **Generate Vulnerable Subgraph**: Extracts the vulnerable portion of the original workflow graph based on the layer attack graph
   - Identifies vulnerable nodes through forward and backward reachability analysis
   - Includes all vulnerable nodes: tools, agents, files, folders, and DB nodes
   - Uses BFS traversal to find intermediate agents that connect vulnerable agents (e.g., orchestrator connecting email_handler_agent and db_agent)
   - Intermediate agent detection: if a vulnerable agent has a neighbor that connects to other vulnerable agents, that neighbor is added as an intermediate agent
   - Preserves all edges between vulnerable nodes
   - Explicitly includes agent-to-agent edges between vulnerable agents (including intermediate agents)
   - Uses tuple-based comparison `(start, end, condition)` to avoid duplicate edges
   - Maps layer-namespaced node names back to original graph node names
   - Maintains workflow structure by preserving agent-to-agent connections

**Fine-grained Nodes:**
Creates detailed nodes like `ToolName::AgentName::FileOrDB::LayerN` for precise attack path visualization.

### 7. Vulnerability Mapping

The vulnerability mapper (`mapper/mapper.py`) annotates nodes and tools with CVE data from `vulnerabilities.json`, matching by node type, name, or category.

### 8. Report Generation

The report generator creates two output formats:

- **HTML Reports**: Interactive visualizations using Jinja2 templates
- **BloodHound JSON**: Open Graph format for import into BloodHound CE

**BloodHound JSON Export Details:**

The BloodHound JSON export maps nodes and edges to specific types for visualization:

**Node Types (Kinds):**
- Agents: `["Agent", "Base"]`
- Tools: `["Tool", "Base"]`
- Custom Tools: `["CustomTool", "Base"]`
- Files: `["File", "Base"]`
- Folders: `["Folder", "Base"]`
- DB Nodes: `["DB", "Base"]`
- MCP Servers: `["MCPServer", "Base"]`

**Edge Types:**
- **AccessesFile**: Tool → File connection
- **AccessesFolder**: Tool → Folder connection
- **AccessesDB**: Tool → DB connection (for database tool to database object)
- **UsesTool**: Agent → Tool connection
- **ReturnsToAgent**: Tool → Agent connection
- **CanPoison**: File/DB → Tool (Layer 1 deconstruction in attack graphs)
- **CanAccess**: Tool → File/DB (Layer 2+ deconstruction in attack graphs)
- **CanSendMSG**: Inter-layer transitions and agent-to-agent connections
- **ToolToTool**: Tool → Tool connections
- **ConnectsTo**: Agent → Agent connections

Edge types follow PascalCase naming convention and are automatically determined based on the source and target node types.

## Key Data Models

All data structures use Pydantic models for validation:

```python
class GraphDefinition(BaseModel):
    name: str
    nodes: List[NodeDefinition]
    edges: List[EdgeDefinition]
    agents: List[Agent]
    tools: List[NodeDefinition]

class NodeDefinition(BaseModel):
    node_type: NodeType  # AGENT, TOOL, FILE, FOLDER, DB, etc.
    name: str
    description: Optional[str]
    category: Optional[ToolType]
    vulnerabilities: List[VulnerabilityDefinition]
    properties: Optional[Dict[str, str]]  # For DB nodes (connection info) and tier assignment
```

## Configuration Files

The system uses both JSON and YAML configuration files:

**JSON Configuration Files:**
- `tool_functional_labels.json`: Maps tool names to functional labels
- `functional_stage_labels.json`: Maps functional labels to vulnerability stages
- `vulnerabilities.json`: CVE data for vulnerability annotation
- `tool_categories.json`: Tool categorization metadata

**YAML Configuration Files:**
- `.agentic_radar_labels.yaml` or `agentic_radar_labels.yaml`: User-defined functional labels for custom tools
- `.agentic_radar_tiers.yaml` or `agentic_radar_tiers.yaml`: User-defined tier assignments for all node types

**File Location Priority:**
YAML configuration files can be placed in either:
1. Project root directory (where the scan command is run) - **takes precedence**
2. Input directory (specified with `-i` flag)

If both locations contain the same file, the project root file is used. This allows project-specific configurations while maintaining flexibility for different input directories.

## Data Flow

1. **Input**: Source code directory containing agentic workflow
2. **Parsing**: AST-based extraction of agents, tools, tasks, crews
3. **Enumeration**: BFS traversal to build complete workflow graph
4. **Conversion**: Framework-specific → Unified GraphDefinition
5. **Attack Graph**: Layer-based attack graph generation (CrewAI)
6. **Annotation**: Vulnerability mapping and optional prompt hardening
7. **Output**: HTML reports and BloodHound JSON exports

## Development Workflow

**Setup:**
```bash
python3 -m venv env
source env/bin/activate
pip install -e .
```

**Run Analysis:**
```bash
python -m agentic_radar.cli scan crewai -i /path/to/project -o report.html
```

**Export to BloodHound:**
```bash
python -m agentic_radar.cli scan crewai -i /path/to/project --export-bloodhound
```

## Key Design Patterns

- **Strategy Pattern**: Framework-specific analyzers implement a common interface
- **Visitor Pattern**: AST visitors for parsing different code structures
- **Builder Pattern**: Graph construction through enumeration and conversion
- **Template Method**: Common workflow orchestration with framework-specific steps

## Future Considerations

- Support for additional agentic frameworks
- Enhanced dynamic tool detection
- Real-time analysis capabilities
- Integration with CI/CD pipelines
- Advanced visualization options
