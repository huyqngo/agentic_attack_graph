# Project Status

This document tracks the current progress, state, and any issues encountered in the Agentic Attack Graph project.

## Current Status

**Project Phase**: Active Development / Maintenance

**Last Updated**: [Current Date]

## Recent Progress

### Completed Items

#### Functional Label System Refactoring ✅
- **Date**: Recent
- **Status**: Completed
- **Details**: 
  - Created `functional_stage_labels.json` for consistent functional label → stage mapping
  - Removed `tool_vul_stage.json` fallback to enforce consistency
  - Updated all code to use functional labels exclusively
  - Tools without functional labels now return empty stages (no fallback)

#### Documentation ✅
- **Date**: Recent
- **Status**: Completed
- **Details**:
  - Created streamlined `docs/architecture.mermaid` diagram
  - Created high-level `docs/technical.md` documentation
  - Created `docs/CUSTOM_TOOL_LABELING.md` guide

#### Database Node Support ✅
- **Date**: Earlier
- **Status**: Completed
- **Details**:
  - Added `DB` node type support
  - Implemented database connection extraction
  - Integrated DB nodes into attack graph generation
  - Added DB node visualization in reports

#### Custom Tool Labeling ✅
- **Date**: Earlier
- **Status**: Completed
- **Details**:
  - Implemented decorator-based labeling
  - Implemented YAML configuration file support
  - Implemented interactive CLI prompt
  - Added multi-label support

#### PI2/PI3 Deconstruction with DB Support ✅
- **Date**: Recent
- **Status**: Completed
- **Details**:
  - Extended deconstruction functionality to support PI2 and PI3 attack types
  - Added DB node detection and handling in deconstruction logic
  - Updated edge rules: Layer 1 = file/DB->tool (CanPoison), Layer 2+ = tool->file/DB (CanAccess)
  - Generalized stage mapping function to support all attack types
  - Updated inter-layer edge handling to work for PI1, PI2, and PI3

#### Vulnerable Subgraph Agent-to-Agent Edge Fix ✅
- **Date**: Recent
- **Status**: Completed
- **Details**:
  - Fixed vulnerable subgraph generation to properly include agent-to-agent edges between vulnerable agents
  - Fixed BFS logic to identify intermediate agents (e.g., orchestrator) that connect vulnerable agents
  - Improved edge detection logic to iterate through original graph edges and use tuple-based duplicate checking
  - Changed from O(n²) to O(m) complexity for better efficiency
  - Ensures all agent-to-agent edges are captured when both agents are in the vulnerable set
  - Intermediate agents are now correctly identified and included in the vulnerable subgraph

#### README Documentation Enhancement and BloodHound Edge Types ✅
- **Date**: Recent
- **Status**: Completed
- **Details**:
  - Enhanced README YAML documentation for functional labels and tiers with comprehensive examples
  - Added file location priority information (project root vs input directory)
  - Added detailed node name format guidelines for agents, tools, files, folders, and DB nodes
  - Added DB node type to BloodHound node kinds mapping (`["DB", "Base"]`)
  - Added AccessesDB edge type for tool-to-DB connections in BloodHound JSON export
  - All edge types follow PascalCase naming convention (AccessesFile, AccessesFolder, AccessesDB, etc.)
  - Improved YAML configuration examples with real-world scenarios

## Current State

### System Components

| Component | Status | Notes |
|-----------|--------|-------|
| CLI Module | ✅ Stable | Typer-based interface working |
| Framework Analyzers | ✅ Stable | All 5 frameworks supported |
| Parsing Layer | ✅ Stable | AST-based parsing functional |
| Graph Enumeration | ✅ Stable | BFS traversal working |
| Attack Graph Generator | ✅ Stable | PI1, PI2, PI3 attack types supported with deconstruction |
| Report Generation | ✅ Stable | HTML and BloodHound JSON exports working with proper edge types (AccessesFile, AccessesFolder, AccessesDB, etc.) |
| Custom Tool Labeling | ✅ Stable | All three methods implemented |
| Database Node Support | ✅ Stable | DB nodes integrated |

### Configuration Files

| File | Status | Purpose |
|------|--------|---------|
| `tool_functional_labels.json` | ✅ Active | Maps tools to functional labels |
| `functional_stage_labels.json` | ✅ Active | Maps functional labels to stages |
| `vulnerabilities.json` | ✅ Active | CVE data for vulnerability annotation |
| `tool_categories.json` | ✅ Active | Tool categorization metadata |
| `.agentic_radar_labels.yaml` | ✅ Active | User-defined functional labels for custom tools |
| `.agentic_radar_tiers.yaml` | ✅ Active | User-defined tier assignments for all node types |

### Known Issues

_No known issues at the moment._

## Architecture Compliance

**Status**: ✅ Compliant

- All components follow the architecture defined in `docs/architecture.mermaid`
- Data flow matches the documented patterns
- Module boundaries are respected
- Separation of concerns maintained

## Technical Specifications Compliance

**Status**: ✅ Compliant

- Implementation follows `docs/technical.md` specifications
- Pydantic models used for data validation
- AST-based parsing for static analysis
- BFS traversal for graph enumeration
- Layer-based attack graph generation

## Test Status

**Status**: ⚠️ Needs Verification

- Unit tests exist in `tests/` directory
- Integration testing status: Unknown
- Test coverage: Unknown

## Next Steps

1. Verify test coverage and ensure all tests pass
2. Monitor for any issues with the functional label refactoring
3. Consider performance optimizations for large codebases
4. Evaluate additional framework support needs

## Blockers

_No current blockers._

## Notes

- The system now uses a consistent functional label → stage mapping approach
- All tools must have functional labels to be assigned to attack graph layers
- The architecture is streamlined and well-documented
- Project follows the defined workflow rules
