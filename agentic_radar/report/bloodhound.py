"""BloodHound Open Graph format converter for agentic attack graphs.

This module converts GraphDefinition objects to BloodHound-compatible
Open Graph JSON format for visualization.
"""

import json
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set

from agentic_radar.graph import (
    EdgeDefinition,
    GraphDefinition,
    NodeDefinition,
    NodeType,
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
    
    # Handle fine-grained nodes with file associations (format: Tool::agent::file)
    parts = node.name.split("::")
    if len(parts) >= 3 and node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
        properties["tool_name"] = parts[0]
        properties["agent_name"] = parts[1]
        if len(parts) >= 3:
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
    
    # Default edge kind
    return "ConnectedTo"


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

