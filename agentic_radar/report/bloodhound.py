"""BloodHound Open Graph format converter for agentic attack graphs.

This module converts GraphDefinition objects to BloodHound-compatible
Open Graph JSON format for visualization.
"""

import json
import re
from typing import Any, Dict, List, Optional, Set

from agentic_radar.graph import NodeType
from agentic_radar.report.graph.parse import (
    EdgeDefinition,
    GraphDefinition,
    NodeDefinition,
)


def convert_to_bloodhound(graph: GraphDefinition, graph_name: str) -> dict:
    """Convert a GraphDefinition to BloodHound Open Graph JSON format.
    
    Args:
        graph: GraphDefinition to convert
        graph_name: Name of the graph for metadata
    
    Returns:
        Dictionary in BloodHound Open Graph format
    """
    # Build node lookup for type checking
    node_lookup: Dict[str, NodeDefinition] = {node.name: node for node in graph.nodes}
    
    # Convert nodes - build name to ID mapping
    bloodhound_nodes: List[dict] = []
    node_ids: Set[str] = set()
    name_to_id: Dict[str, str] = {}  # Map original node names to sanitized IDs
    
    for node in graph.nodes:
        node_dict = _convert_node(node)
        # Ensure unique IDs
        original_id = node_dict["id"]
        node_id = _ensure_unique_id(original_id, node_ids)
        node_dict["id"] = node_id
        node_ids.add(node_id)
        name_to_id[node.name] = node_id  # Store mapping
        bloodhound_nodes.append(node_dict)
    
    # Convert edges
    bloodhound_edges: List[dict] = []
    
    for edge in graph.edges:
        start_node = node_lookup.get(edge.start)
        end_node = node_lookup.get(edge.end)
        
        # Get IDs from mapping
        start_id = name_to_id.get(edge.start)
        end_id = name_to_id.get(edge.end)
        
        if start_id and end_id:
            edge_dict = _convert_edge_with_ids(
                edge, start_id, end_id, start_node, end_node
            )
            if edge_dict:
                bloodhound_edges.append(edge_dict)
    
    return {
        "graph": {
            "nodes": bloodhound_nodes,
            "edges": bloodhound_edges,
        }
    }


def _convert_node(node: NodeDefinition) -> dict:
    """Convert a NodeDefinition to BloodHound node format.
    
    Args:
        node: NodeDefinition to convert
    
    Returns:
        Dictionary representing a BloodHound node
    """
    node_id = _generate_node_id(node)
    kinds = _map_node_type_to_kinds(node.node_type)
    
    properties: Dict[str, Any] = {
        "name": node.name,
    }
    
    if node.label:
        properties["label"] = node.label
    if node.description:
        properties["description"] = node.description
    if node.category:
        properties["category"] = node.category.value
    
    # Note: Vulnerability information is excluded from BloodHound JSON export
    
    # Handle layer attack graph nodes (format: Tool::agent::file::layer1)
    if "::layer" in node.name:
        layer_match = re.search(r"::layer(\d+)$", node.name)
        if layer_match:
            properties["layer"] = int(layer_match.group(1))
            # Extract base name without layer suffix
            base_name = node.name.rsplit("::layer", 1)[0]
            properties["base_name"] = base_name
    
    # Handle stage-scoped nodes (from PI1 deconstruction): extract stage from node name suffix
    # Format: Tool::agent_ENTRY, file_path_DATABASE, etc.
    stage_match = re.search(r"_(ENTRY|DATABASE|EXFILTRATE|CODE_EXECUTE|FILE_WRITE)$", node.name)
    if stage_match:
        stage = stage_match.group(1)
        properties["Stage"] = stage
    
    # Handle fine-grained nodes with file associations (format: Tool::agent::file)
    # For stage-scoped nodes, need to extract before the stage suffix
    base_name_for_parsing = node.name
    if stage_match:
        base_name_for_parsing = node.name.rsplit(f"_{stage_match.group(1)}", 1)[0]
    
    parts = base_name_for_parsing.split("::")
    if len(parts) >= 3 and node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
        properties["tool_name"] = parts[0]
        properties["agent_name"] = parts[1]
        properties["file_path"] = "::".join(parts[2:])  # Handle paths with ::
    
    return {
        "id": node_id,
        "kinds": kinds,
        "properties": properties,
    }


def _generate_node_id(node: NodeDefinition) -> str:
    """Generate a unique node ID from NodeDefinition.
    
    Args:
        node: NodeDefinition to generate ID for
    
    Returns:
        String ID (sanitized)
    """
    # Use node name as base, sanitize it
    base_id = node.name
    
    # Prefix with node type for clarity
    type_prefix = _get_node_type_prefix(node.node_type)
    
    # Sanitize: remove/replace special characters
    sanitized = re.sub(r'[^\w\-_::.]', '_', base_id)
    sanitized = re.sub(r'_{2,}', '_', sanitized)  # Replace multiple underscores
    
    return f"{type_prefix}-{sanitized}"


def _get_node_type_prefix(node_type: NodeType) -> str:
    """Get a prefix string for node type.
    
    Args:
        node_type: NodeType enum value
    
    Returns:
        Prefix string
    """
    mapping = {
        NodeType.AGENT: "AGENT",
        NodeType.TOOL: "TOOL",
        NodeType.CUSTOM_TOOL: "CUSTOMTOOL",
        NodeType.MCP_SERVER: "MCP",
        NodeType.FILE: "FILE",
        NodeType.FOLDER: "FOLDER",
        NodeType.BASIC: "BASIC",
        NodeType.DEFAULT: "NODE",
    }
    return mapping.get(node_type, "NODE")


def _ensure_unique_id(base_id: str, existing_ids: Set[str]) -> str:
    """Ensure an ID is unique by appending a suffix if needed.
    
    Args:
        base_id: Base ID to check
        existing_ids: Set of existing IDs
    
    Returns:
        Unique ID
    """
    if base_id not in existing_ids:
        return base_id
    
    counter = 1
    while f"{base_id}-{counter}" in existing_ids:
        counter += 1
    
    return f"{base_id}-{counter}"


def _map_node_type_to_kinds(node_type: NodeType) -> List[str]:
    """Map NodeType to BloodHound kinds array.
    
    Args:
        node_type: NodeType enum value
    
    Returns:
        List of kind strings (primary type first)
    """
    mapping = {
        NodeType.AGENT: ["Agent", "Base"],
        NodeType.TOOL: ["Tool", "Base"],
        NodeType.CUSTOM_TOOL: ["CustomTool", "Base"],
        NodeType.MCP_SERVER: ["MCPServer", "Base"],
        NodeType.FILE: ["File", "Base"],
        NodeType.FOLDER: ["Folder", "Base"],
        NodeType.BASIC: ["Basic", "Base"],
        NodeType.DEFAULT: ["Base"],
    }
    return mapping.get(node_type, ["Base"])


def _convert_edge_with_ids(
    edge: EdgeDefinition,
    start_id: str,
    end_id: str,
    start_node: Optional[NodeDefinition],
    end_node: Optional[NodeDefinition],
) -> Optional[dict]:
    """Convert an EdgeDefinition to BloodHound edge format using pre-computed IDs.
    
    Args:
        edge: EdgeDefinition to convert
        start_id: Start node ID (already sanitized)
        end_id: End node ID (already sanitized)
        start_node: Start node definition (optional)
        end_node: End node definition (optional)
    
    Returns:
        Dictionary representing a BloodHound edge, or None if invalid
    """
    # Determine edge kind based on condition and node types
    start_type = start_node.node_type if start_node else NodeType.DEFAULT
    end_type = end_node.node_type if end_node else NodeType.DEFAULT
    edge_kind = _map_edge_condition_to_kind(edge.condition, start_type, end_type, edge)
    
    properties: Dict[str, Any] = {}
    if edge.condition:
        properties["condition"] = edge.condition
    
    return {
        "start": {
            "match_by": "id",
            "value": start_id,
        },
        "end": {
            "match_by": "id",
            "value": end_id,
        },
        "kind": edge_kind,
        "properties": properties if properties else None,
    }


def _map_edge_condition_to_kind(
    condition: Optional[str],
    start_type: NodeType,
    end_type: NodeType,
    edge: EdgeDefinition,
) -> str:
    """Map edge condition and node types to BloodHound edge kind.
    
    Args:
        condition: Edge condition string
        start_type: Start node type
        end_type: End node type
        edge: Full edge definition for context
    
    Returns:
        Edge kind string
    """
    # Handle new deconstruction edge types
    if condition == "CanPoison":
        return "CanPoison"
    if condition == "CanAccess":
        return "CanAccess"
    if condition == "CanSendMSG":
        return "CanSendMSG"
    
    # Handle layer transitions
    if condition and condition.startswith("layer_"):
        return "LayerTransition"
    
    # Handle specific conditions
    if condition == "tool_call":
        return "ToolCall"
    if condition == "handoff":
        return "AgentHandoff"
    
    # Map based on node types
    if start_type == NodeType.AGENT:
        if end_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
            return "UsesTool"
        elif end_type == NodeType.AGENT:
            return "ConnectsTo"
        elif end_type == NodeType.MCP_SERVER:
            return "UsesMCPServer"
    
    elif start_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
        if end_type == NodeType.AGENT:
            return "ReturnsToAgent"
        elif end_type == NodeType.FILE:
            return "AccessesFile"
        elif end_type == NodeType.FOLDER:
            return "AccessesFolder"
        elif end_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
            return "ToolToTool"
    
    elif start_type == NodeType.FILE:
        if end_type == NodeType.FOLDER:
            return "ContainedInFolder"
        elif end_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
            return "AccessedByTool"
    
    elif start_type == NodeType.FOLDER:
        if end_type == NodeType.FILE:
            return "ContainsFile"
        elif end_type == NodeType.FOLDER:
            return "ContainsFolder"
    
    elif start_type == NodeType.MCP_SERVER:
        if end_type == NodeType.AGENT:
            return "UsedByAgent"
    
    # Default edge kind - changed from "ConnectedTo" to "CanSendMSG" for workflow graphs
    return "CanSendMSG"


def _get_pi1_stage_from_layer(layer: int) -> Optional[str]:
    """Get PI1 vulnerability stage name from layer number.
    
    Args:
        layer: Layer number (1, 2, or 3)
    
    Returns:
        Stage name (ENTRY, DATABASE, EXFILTRATE) or None
    """
    mapping = {
        1: "ENTRY",
        2: "DATABASE",
        3: "EXFILTRATE",
    }
    return mapping.get(layer)


def deconstruct_pi1_layer_graph(graph: GraphDefinition) -> GraphDefinition:
    """Deconstruct PI1 layer attack graph by splitting fine-grained nodes and updating edges.
    
    This function:
    1. Creates stage-scoped nodes (appends _ENTRY, _DATABASE, _EXFILTRATE to node names)
    2. Deconstructs tool::agent::file::layerN nodes into separate tool and file/folder nodes
    3. Adds layer-specific deconstruction edges (CanPoison for Layer 1, CanAccess for Layer 2)
    4. Updates inter-layer edges with strict rules (CanSendMSG for Tool(ENTRY)->Tool(DATABASE) and File(DATABASE)->Tool(EXFILTRATE))
    
    Args:
        graph: GraphDefinition for a PI1 layer attack graph
    
    Returns:
        New GraphDefinition with deconstructed nodes and updated edges
    """
    new_nodes: List[NodeDefinition] = []
    new_edges: List[EdgeDefinition] = []
    
    # Mapping from original node name to new stage-scoped node names
    # For deconstructed nodes: original -> [tool_node_name, file_node_name]
    # For non-deconstructed nodes: original -> [stage_scoped_name]
    node_name_mapping: Dict[str, List[str]] = {}
    
    # Track created nodes to avoid duplicates (keyed by stage-scoped name)
    seen_nodes: Dict[str, NodeDefinition] = {}
    # Track file/folder nodes separately for easier lookup
    file_nodes: Set[str] = set()
    
    # Build lookup for original nodes to get layer info
    original_node_lookup: Dict[str, NodeDefinition] = {node.name: node for node in graph.nodes}
    
    # Process each node
    for node in graph.nodes:
        # Check if node has layer suffix
        if "::layer" in node.name:
            layer_match = re.search(r"::layer(\d+)$", node.name)
            if layer_match:
                layer_num = int(layer_match.group(1))
                
                # Get PI1 stage for this layer
                stage = _get_pi1_stage_from_layer(layer_num)
                if not stage:
                    # Not a valid PI1 layer, keep as-is
                    new_nodes.append(node)
                    node_name_mapping[node.name] = [node.name]
                    continue
                
                # Remove layer suffix to get base name
                base_name = node.name.rsplit("::layer", 1)[0]
                
                # Check if this is a tool::agent::file_path format node
                parts = base_name.split("::")
                
                if len(parts) >= 3 and node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
                    # This is a fine-grained node: Tool::agent::file_path
                    tool_name = parts[0]
                    agent_name = parts[1]
                    file_path = "::".join(parts[2:])  # Handle paths with ::
                    
                    # Determine if file_path is a file or folder
                    is_file = bool(re.search(r'\.[a-zA-Z0-9]+$', file_path))
                    file_node_type = NodeType.FILE if is_file else NodeType.FOLDER
                    
                    # Create stage-scoped tool node name
                    tool_node_name = f"{tool_name}::{agent_name}_{stage}"
                    
                    # Create tool node if not already created
                    if tool_node_name not in seen_nodes:
                        tool_node = NodeDefinition(
                            node_type=node.node_type,
                            name=tool_node_name,
                            description=node.description,
                            label=tool_node_name,
                            category=node.category,
                            vulnerabilities=node.vulnerabilities,
                        )
                        seen_nodes[tool_node_name] = tool_node
                        new_nodes.append(tool_node)
                    
                    # Create stage-scoped file node name
                    file_node_name = f"{file_path}_{stage}"
                    
                    # Create file node if not already created
                    if file_node_name not in seen_nodes:
                        file_node = NodeDefinition(
                            node_type=file_node_type,
                            name=file_node_name,
                            description=file_path,
                            label=file_node_name,
                            category=None,
                            vulnerabilities=[],
                        )
                        seen_nodes[file_node_name] = file_node
                        file_nodes.add(file_node_name)
                        new_nodes.append(file_node)
                    
                    # Create deconstruction edge based on layer
                    if layer_num == 1:
                        # Layer 1: file/folder -> tool (CanPoison)
                        edge = EdgeDefinition(
                            start=file_node_name,
                            end=tool_node_name,
                            condition="CanPoison",
                        )
                        new_edges.append(edge)
                    elif layer_num == 2:
                        # Layer 2: tool -> file/folder (CanAccess)
                        edge = EdgeDefinition(
                            start=tool_node_name,
                            end=file_node_name,
                            condition="CanAccess",
                        )
                        new_edges.append(edge)
                    
                    # Map original node to both new nodes
                    node_name_mapping[node.name] = [tool_node_name, file_node_name]
                else:
                    # Node doesn't have file association, create stage-scoped node
                    stage_scoped_name = f"{base_name}_{stage}"
                    
                    if stage_scoped_name not in seen_nodes:
                        new_node = NodeDefinition(
                            node_type=node.node_type,
                            name=stage_scoped_name,
                            description=node.description,
                            label=stage_scoped_name,
                            category=node.category,
                            vulnerabilities=node.vulnerabilities,
                        )
                        seen_nodes[stage_scoped_name] = new_node
                        new_nodes.append(new_node)
                    
                    node_name_mapping[node.name] = [stage_scoped_name]
            else:
                # Node has ::layer but couldn't parse, keep as-is
                new_nodes.append(node)
                node_name_mapping[node.name] = [node.name]
        else:
            # Node doesn't have layer suffix, keep as-is
            new_nodes.append(node)
            node_name_mapping[node.name] = [node.name]
    
    # Process edges
    for edge in graph.edges:
        start_mapped = node_name_mapping.get(edge.start, [edge.start])
        end_mapped = node_name_mapping.get(edge.end, [edge.end])
        
        # Get layer information from original nodes
        start_node = original_node_lookup.get(edge.start)
        end_node = original_node_lookup.get(edge.end)
        
        start_layer = None
        end_layer = None
        
        if start_node and "::layer" in start_node.name:
            layer_match = re.search(r"::layer(\d+)$", start_node.name)
            if layer_match:
                start_layer = int(layer_match.group(1))
        
        if end_node and "::layer" in end_node.name:
            layer_match = re.search(r"::layer(\d+)$", end_node.name)
            if layer_match:
                end_layer = int(layer_match.group(1))
        
        # Handle PI1 inter-layer edges (strict rules)
        if start_layer and end_layer:
            # Layer 1 -> Layer 2 inter-layer edge
            if start_layer == 1 and end_layer == 2:
                # Find tool nodes from layer1 and layer2
                start_tool = None
                end_tool = None
                for name in start_mapped:
                    # Tool nodes have :: in name and end with _ENTRY
                    if "::" in name and name.endswith("_ENTRY"):
                        start_tool = name
                        break
                for name in end_mapped:
                    # Tool nodes have :: in name and end with _DATABASE
                    if "::" in name and name.endswith("_DATABASE"):
                        end_tool = name
                        break
                
                if start_tool and end_tool:
                    new_edge = EdgeDefinition(
                        start=start_tool,
                        end=end_tool,
                        condition="CanSendMSG",
                    )
                    new_edges.append(new_edge)
                    continue
            
            # Layer 2 -> Layer 3 inter-layer edge
            if start_layer == 2 and end_layer == 3:
                # Find file/folder node from layer2 (preferred) or tool node (fallback for non-splitable)
                # and tool node from layer3
                start_node = None
                end_tool = None
                
                # First try to find a file/folder node from layer2 (preferred for splitable nodes)
                for name in start_mapped:
                    if name.endswith("_DATABASE"):
                        node_obj = seen_nodes.get(name)
                        if node_obj and node_obj.node_type in (NodeType.FILE, NodeType.FOLDER):
                            start_node = name
                            break
                
                # If no file node found, fall back to tool node from layer2 (non-splitable case)
                if not start_node:
                    for name in start_mapped:
                        if name.endswith("_DATABASE"):
                            node_obj = seen_nodes.get(name)
                            if node_obj and node_obj.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
                                start_node = name
                                break
                
                for name in end_mapped:
                    # Tool nodes have :: in name and end with _EXFILTRATE
                    if "::" in name and name.endswith("_EXFILTRATE"):
                        end_tool = name
                        break
                
                if start_node and end_tool:
                    new_edge = EdgeDefinition(
                        start=start_node,
                        end=end_tool,
                        condition="CanSendMSG",
                    )
                    new_edges.append(new_edge)
                    continue
        
        # For other edges (non-inter-layer), reconnect using the mapping
        # Strategy: If both nodes were deconstructed, prefer tool-to-tool connection
        # If only one was deconstructed, connect to the appropriate part
        
        # Find tool nodes in mappings
        start_tools = [n for n in start_mapped if "::" in n]
        end_tools = [n for n in end_mapped if "::" in n]
        start_files = [n for n in start_mapped if "::" not in n]
        end_files = [n for n in end_mapped if "::" not in n]
        
        # Check if nodes were deconstructed
        start_was_deconstructed = len(start_mapped) == 2 and len(start_tools) == 1 and len(start_files) == 1
        end_was_deconstructed = len(end_mapped) == 2 and len(end_tools) == 1 and len(end_files) == 1
        
        # Determine which connections to make
        connections_to_make = []
        
        if start_was_deconstructed and end_was_deconstructed:
            # Both deconstructed: connect tool-to-tool
            if start_tools and end_tools:
                connections_to_make.append((start_tools[0], end_tools[0]))
        elif start_was_deconstructed:
            # Start deconstructed: connect tool to end
            if start_tools:
                for end_name in end_mapped:
                    connections_to_make.append((start_tools[0], end_name))
        elif end_was_deconstructed:
            # End deconstructed: connect start to tool
            if end_tools:
                for start_name in start_mapped:
                    connections_to_make.append((start_name, end_tools[0]))
        else:
            # Neither deconstructed: connect all combinations
            for start_name in start_mapped:
                for end_name in end_mapped:
                    if start_name != end_name:
                        connections_to_make.append((start_name, end_name))
        
        # Create edges
        for start_name, end_name in connections_to_make:
            # Skip if this is a deconstructed edge within the same original node
            # (CanPoison/CanAccess edges already created during deconstruction)
            start_original = None
            end_original = None
            for orig_name, mapped_names in node_name_mapping.items():
                if start_name in mapped_names:
                    start_original = orig_name
                if end_name in mapped_names:
                    end_original = orig_name
            
            # If both are from the same original node and it's a file-tool connection, skip
            if start_original == end_original and start_original:
                if len(node_name_mapping.get(start_original, [])) == 2:
                    # Check if this is the internal deconstruction edge
                    if (start_name in start_files and end_name in end_tools) or \
                       (start_name in start_tools and end_name in end_files):
                        continue
            
            # Use original condition
            condition = edge.condition
            
            new_edge = EdgeDefinition(
                start=start_name,
                end=end_name,
                condition=condition,
            )
            new_edges.append(new_edge)
    
    # Create new graph definition
    return GraphDefinition(
        name=graph.name,
        framework=graph.framework,
        nodes=new_nodes,
        edges=new_edges,
        agents=graph.agents,
        tools=[n for n in new_nodes if n.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL)],
        hardened_prompts=graph.hardened_prompts,
    )


def export_bloodhound_json(graph: GraphDefinition, output_file: str) -> None:
    """Export a graph to BloodHound JSON format and write to file.
    
    Args:
        graph: GraphDefinition to export
        output_file: Path to output JSON file
    """
    bloodhound_data = convert_to_bloodhound(graph, graph.name)
    
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(bloodhound_data, f, indent=2, ensure_ascii=False)
    
    print(f"BloodHound JSON exported to {output_file}")

