# Development Tasks

This file tracks current development tasks, requirements, and acceptance criteria for the Agentic Attack Graph project.

## Current Sprint Tasks

_No active tasks at the moment. Add new tasks below as they are identified._

## Task Template

When adding new tasks, use the following structure:

```markdown
## TASK-XXX: [Short Description]
Status: [Pending | In Progress | Completed | Blocked]
Priority: [High | Medium | Low]
Dependencies: [None | List dependencies]

### Requirements
- Requirement 1
- Requirement 2
- Requirement 3

### Acceptance Criteria
1. Criterion 1
2. Criterion 2
3. Criterion 3

### Technical Notes
- Technical consideration 1
- Technical consideration 2
- Reference to docs/technical.md if applicable
```

## Completed Tasks

### TASK-001: Functional Label to Stage Mapping Refactoring
Status: Completed
Priority: High
Dependencies: None

### Requirements
- Create functional_stage_labels.json for functional label → stage mapping
- Remove tool_vul_stage.json fallback
- Update attack_graph_generator_v2.py to use functional labels exclusively

### Acceptance Criteria
1. functional_stage_labels.json created with all functional label mappings
2. tool_vul_stage.json removed from codebase
3. All code updated to use functional labels only
4. Tools without functional labels return empty stages (no fallback)

### Technical Notes
- Follow functional label → stage mapping pattern from docs/technical.md
- Ensure consistency across all framework analyzers

---

### TASK-002: Architecture Documentation
Status: Completed
Priority: Medium
Dependencies: None

### Requirements
- Create streamlined architecture diagram
- Create high-level technical documentation

### Acceptance Criteria
1. docs/architecture.mermaid created with system architecture
2. docs/technical.md created with technical specifications
3. Documentation follows project standards

### Technical Notes
- Keep architecture diagram at medium detail level
- Technical docs should be high-level, not overly detailed

---

### TASK-003: Custom Tool Labeling System
Status: Completed
Priority: High
Dependencies: None

### Requirements
- Decorator-based labeling support
- YAML configuration file support
- Interactive CLI prompt for unlabeled tools
- Multi-label support

### Acceptance Criteria
1. Tools can be labeled via @tool(functional_label="...")
2. Tools can be labeled via .agentic_radar_labels.yaml
3. Interactive prompt appears for unlabeled tools
4. Tools can have multiple functional labels

### Technical Notes
- Follow custom tool labeling guide in docs/CUSTOM_TOOL_LABELING.md
- Support comma-separated labels for multi-functionality

---

### TASK-004: Database Node Support
Status: Completed
Priority: High
Dependencies: None

### Requirements
- Add DB node type to NodeType enum
- Extract database connections from tools
- Integrate DB nodes into attack graph generation
- Add DB node visualization in reports

### Acceptance Criteria
1. DB node type added to graph.py
2. Database connections extracted from PGSearchTool, MySQLSearchTool, etc.
3. DB nodes appear in attack graphs
4. DB nodes visualized in HTML and BloodHound reports

### Technical Notes
- DB node naming: scheme::user::database or scheme::user::database::table_name
- Store connection info in node properties
- Follow file node pattern for DB node behavior

---

### TASK-005: Vulnerable Subgraph Agent-to-Agent Edge Fix
Status: Completed
Priority: High
Dependencies: None

### Requirements
- Fix BFS logic to identify intermediate agents that connect vulnerable agents
- Ensure agent-to-agent edges are included in vulnerable subgraph
- Improve edge detection efficiency

### Acceptance Criteria
1. Intermediate agents (e.g., orchestrator) are correctly identified and included
2. All agent-to-agent edges between vulnerable agents are preserved
3. Vulnerable subgraph maintains workflow structure
4. Edge detection uses O(m) complexity instead of O(n²)

### Technical Notes
- BFS logic now checks if neighbors connect to other vulnerable agents
- Uses tuple-based comparison for duplicate edge detection
- Intermediate agents are added to all_vulnerable_agents set
- See docs/technical.md for detailed algorithm description

---

### TASK-006: README Documentation Enhancement and BloodHound Edge Types
Status: Completed
Priority: Medium
Dependencies: None

### Requirements
- Enhance README YAML documentation for functional labels and tiers
- Add DB node type to BloodHound node kinds mapping
- Add AccessesDB edge type for tool-to-DB connections

### Acceptance Criteria
1. README has comprehensive YAML examples with file location priority information
2. README includes detailed node name format guidelines for all node types
3. DB node type mapped to ["DB", "Base"] in BloodHound node kinds
4. AccessesDB edge type works correctly for tool-to-DB connections
5. All edge types follow PascalCase naming convention (AccessesFile, AccessesFolder, AccessesDB, etc.)
6. Documentation files (technical.md, status.md, tasks.md) updated to reflect changes

### Technical Notes
- YAML files can be placed in project root or input directory (project root takes precedence)
- BloodHound edge types are automatically determined based on source and target node types
- DB nodes follow the same pattern as file and folder nodes for consistency
- See docs/technical.md for BloodHound export details

## Future Tasks

### Potential Enhancements

- [ ] Support for additional agentic frameworks
- [ ] Enhanced dynamic tool detection
- [ ] Real-time analysis capabilities
- [ ] Integration with CI/CD pipelines
- [ ] Advanced visualization options
- [ ] Performance optimizations for large codebases
- [ ] Additional vulnerability detection patterns

## Notes

- Tasks should be validated against `docs/architecture.mermaid` before implementation
- All changes should follow specifications in `docs/technical.md`
- Progress should be tracked in `docs/status.md`
