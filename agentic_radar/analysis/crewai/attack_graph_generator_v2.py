"""New attack graph generator for CrewAI prompt injection vulnerability analysis.

This module implements a layer-based attack graph analysis that identifies potential
attack chains through entry points, database pivots, and exfiltration/impact stages.

The new approach:
1. Creates bipartite/tripartite layer graphs (Layer 1: ENTRY, Layer 2: DATABASE, Layer 3: EXFILTRATE)
2. Supports multi-stage tools (tools can appear in multiple layers)
3. Creates fine-grained nodes (tool:agent:file) with file associations
4. Only considers 1-layer depth for file associations
5. Generates vulnerable subgraphs from layer attack graphs
"""

from __future__ import annotations

import json
from collections import defaultdict, deque
from copy import deepcopy
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple

import importlib_resources as resources

from agentic_radar.graph import EdgeDefinition, GraphDefinition, NodeDefinition, NodeType

# Constants for vulnerability stages
STAGE_ENTRY_ONLINE = "ENTRY_ONLINE"
STAGE_ENTRY_OFFLINE = "ENTRY_OFFLINE"
STAGE_DATABASE = "DATABASE"
STAGE_EXFILTRATE = "EXFILTRATE"
STAGE_CODE_EXECUTE = "CODE_EXECUTE"
STAGE_FILE_WRITE = "FILE_WRITE"
STAGE_DEFAULT = "DEFAULT"

STAGE_SEPARATOR = "\nSTAGE:"
TOOL_CONFIG_PREFIX = "\nTOOL_CONFIG:"
FUNCTIONAL_LABEL_PREFIX = "\nFUNCTIONAL_LABEL:"

TOOL_CONFIG_KEYS = {
    "WebsiteSearchTool": "website_url",
    "YoutubeVideoSearchTool": "youtube_video_url",
    "YoutubeChannelSearchTool": "youtube_channel_handle",
}


class AttackType(str, Enum):
    """Types of prompt injection attacks."""
    PI1 = "PI1"  # Entry -> Database -> Exfiltration (3 layers)
    PI2 = "PI2"  # Entry -> Code Execute (2 layers)
    PI3 = "PI3"  # Entry -> File Write (2 layers)


@dataclass
class LayerAttackGraphResult:
    """Result containing both layer attack graph and vulnerable subgraph."""
    success: bool
    layer_attack_graph: Optional[GraphDefinition]  # The bipartite/tripartite layer graph
    vulnerable_subgraph: Optional[GraphDefinition]  # The vulnerable part of original workflow
    message: str
    vulnerable_layer_node_names: Optional[Set[str]] = None  # Layer-namespaced node names that form complete attack chain


# ============================================================================
# Step 1: Load Functional Label -> Stage Mapping
# ============================================================================

def load_functional_stage_labels() -> Dict[str, List[str]]:
    """Load functional label -> vulnerability stage mappings from JSON.
    
    Returns:
        Dictionary mapping functional labels to list of stages.
        Returns empty dict if file cannot be loaded.
    """
    try:
        json_path = resources.files("agentic_radar.analysis.crewai").joinpath(
            "functional_stage_labels.json"
        )
        json_text = json_path.read_text()
        mapping = json.loads(json_text)

        normalized: Dict[str, List[str]] = {}
        for label, stage_value in mapping.items():
            if isinstance(stage_value, list):
                normalized[str(label)] = [str(s) for s in stage_value if s is not None]
            elif isinstance(stage_value, str):
                normalized[str(label)] = [stage_value]
            else:
                print(f"Warning: Unknown stage format for functional label {label}: {stage_value}")
                normalized[str(label)] = []
        return normalized
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"Warning: Error loading functional_stage_labels.json: {e}")
        return {}


_FUNCTIONAL_STAGE_LABELS_CACHE: Optional[Dict[str, List[str]]] = None


def get_stages_from_functional_label(functional_label: Optional[str]) -> List[str]:
    """Map a single functional label to vulnerability stages.
    
    This mapping is used for both custom tools and predefined tools
    to ensure consistent stage assignment based on functional labels.
    
    Args:
        functional_label: Functional label string (e.g., "search_database")
    
    Returns:
        List of vulnerability stages for this functional label.
        Returns empty list if label not found or None.
    """
    if not functional_label:
        return []

    global _FUNCTIONAL_STAGE_LABELS_CACHE
    if _FUNCTIONAL_STAGE_LABELS_CACHE is None:
        _FUNCTIONAL_STAGE_LABELS_CACHE = load_functional_stage_labels()

    return _FUNCTIONAL_STAGE_LABELS_CACHE.get(functional_label, [])


def get_stages_from_functional_labels(functional_labels: List[str]) -> List[str]:
    """Map multiple functional labels to vulnerability stages.
    
    Returns union of all stages from all labels.
    
    Args:
        functional_labels: List of functional label strings (e.g., ["send_email", "read_email"])
    
    Returns:
        List of vulnerability stages (union of all stages from all labels).
        Returns empty list if no labels provided.
    """
    if not functional_labels:
        return []
    
    all_stages = set()
    for label in functional_labels:
        stages = get_stages_from_functional_label(label)
        all_stages.update(stages)
    return sorted(list(all_stages))


def _parse_tool_config(description: Optional[str]) -> Dict[str, str]:
    if not description or TOOL_CONFIG_PREFIX not in description:
        return {}
    try:
        config_text = description.split(TOOL_CONFIG_PREFIX, 1)[1].strip()
        if not config_text:
            return {}
        config = json.loads(config_text)
        if isinstance(config, dict):
            return {str(k): str(v) for k, v in config.items() if v is not None}
    except (ValueError, TypeError, json.JSONDecodeError):
        return {}
    return {}


def load_functional_labels() -> Dict[str, str]:
    """Load tool functional label mappings from JSON.
    
    Returns:
        Dictionary mapping tool names to functional labels.
        Returns empty dict if file cannot be loaded.
    """
    try:
        json_path = resources.files("agentic_radar.analysis.crewai").joinpath(
            "tool_functional_labels.json"
        )
        json_text = json_path.read_text()
        return json.loads(json_text)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"Warning: Error loading tool_functional_labels.json: {e}")
        return {}


def _parse_functional_label(description: Optional[str]) -> Optional[List[str]]:
    """Extract functional label(s) from node description.
    
    Supports both single label and comma-separated multiple labels:
    - FUNCTIONAL_LABEL:send_email
    - FUNCTIONAL_LABEL:send_email,read_email
    
    Args:
        description: Node description that may contain FUNCTIONAL_LABEL: prefix
    
    Returns:
        List of functional labels if found, None otherwise
    """
    if not description or FUNCTIONAL_LABEL_PREFIX not in description:
        return None
    try:
        label_text = description.split(FUNCTIONAL_LABEL_PREFIX, 1)[1].strip()
        # Take the first line in case there's more content after
        label_line = label_text.split("\n")[0].strip()
        if not label_line:
            return None
        
        # Parse comma-separated labels
        labels = [l.strip() for l in label_line.split(",") if l.strip()]
        return labels if labels else None
    except (ValueError, IndexError):
        return None


def get_tool_functional_label(
    tool_name: str,
    functional_label_mapping: Dict[str, str],
    node_description: Optional[str] = None
) -> Optional[List[str]]:
    """Get functional label(s) for a tool, with dynamic detection for configurable tools.
    
    Priority order:
    1. FUNCTIONAL_LABEL in node description (for custom tools)
    2. Predefined tool mapping
    3. Dynamic tool detection (for configurable predefined tools)
    
    Args:
        tool_name: Base tool name
        functional_label_mapping: Functional label mapping dictionary (for predefined tools)
        node_description: Optional node description containing FUNCTIONAL_LABEL or TOOL_CONFIG
    
    Returns:
        List of functional labels for the tool, or None if not found
    """
    # First check if functional label is in description (custom tools)
    if node_description:
        description_labels = _parse_functional_label(node_description)
        if description_labels:
            return description_labels
    
    # Check predefined tool mapping
    base_label = functional_label_mapping.get(tool_name)
    config_key = TOOL_CONFIG_KEYS.get(tool_name)
    
    # For dynamic tools, check if config has URL parameter
    if config_key and node_description:
        config = _parse_tool_config(node_description)
        if config.get(config_key):
            # Fixed scenario: URL parameter provided -> search_query
            return ["search_query"]
        # Dynamic scenario: No URL parameter -> use default (search_url)
    
    # Convert single label to list for consistency
    if base_label:
        return [base_label]
    
    return None


def get_tool_stages_for_node(
    node: NodeDefinition,
    functional_label_mapping: Optional[Dict[str, str]] = None
) -> List[str]:
    """Get stages for a tool node, using functional labels if available.
    
    Priority:
    1. Functional label from node description (custom tools)
    2. Functional label from predefined tool mapping
    3. Dynamic tool config override (for URL-based tools)
    
    Args:
        node: Node definition
        functional_label_mapping: Optional functional label mapping dictionary
    
    Returns:
        List of stages for this tool. Returns [] if the tool has no functional label.
    """
    base_tool_name = extract_base_tool_name(node.name)
    
    # First try to get functional label from node description (custom tools)
    functional_labels = None
    if node.description:
        functional_labels = _parse_functional_label(node.description)
    
    # If not in description, try predefined tool mapping
    if not functional_labels and functional_label_mapping:
        base_label = functional_label_mapping.get(base_tool_name)
        if base_label:
            # Convert single string to list for consistency
            functional_labels = [base_label] if isinstance(base_label, str) else base_label
    
    # Use functional labels to get stages if available
    if functional_labels:
        # Handle both single label (list with one item) and multiple labels
        stages_from_labels = get_stages_from_functional_labels(functional_labels)
        if stages_from_labels:
            # Check for dynamic tool config override
            config_key = TOOL_CONFIG_KEYS.get(base_tool_name)
            if config_key:
                config = _parse_tool_config(node.description)
                if config.get(config_key):
                    # Fixed scenario: URL parameter provided -> search_query -> ENTRY_ONLINE only
                    return [STAGE_ENTRY_ONLINE]
            return stages_from_labels

    # No functional label -> no stages (no fallback)
    return []


# ============================================================================
# Step 2: Extract Fine-grained Nodes with File Associations
# ============================================================================

def extract_base_tool_name(namespaced_name: str) -> str:
    """Extract base tool name from namespaced format.
    
    Args:
        namespaced_name: Tool name possibly in format "ToolName::agent_name" or "ToolName::agent_name::file_path"
    
    Returns:
        Base tool name without agent/file namespace
    """
    return namespaced_name.split("::")[0]


def extract_agent_from_tool_name(namespaced_name: str) -> Optional[str]:
    """Extract agent name from namespaced tool name.
    
    Args:
        namespaced_name: Tool name in format "ToolName::agent_name" or "ToolName::agent_name::file_path"
    
    Returns:
        Agent name if present, None otherwise
    """
    parts = namespaced_name.split("::")
    if len(parts) >= 2:
        return parts[1]
    return None


def extract_file_from_tool_name(namespaced_name: str) -> Optional[str]:
    """Extract file path from fine-grained tool name.
    
    Args:
        namespaced_name: Tool name in format "ToolName::agent_name::file_path"
    
    Returns:
        File path if present, None otherwise
    """
    parts = namespaced_name.split("::")
    if len(parts) >= 3:
        return "::".join(parts[2:])  # Handle paths that might contain ::
    return None


def extract_database_from_tool_name(namespaced_name: str) -> Optional[str]:
    """Extract database node name from fine-grained tool name.
    
    Args:
        namespaced_name: Tool name in format "ToolName::agent_name::db_node_name"
    
    Returns:
        DB node name if present, None otherwise
    """
    parts = namespaced_name.split("::")
    if len(parts) >= 3:
        return "::".join(parts[2:])  # Handle DB names that might contain ::
    return None


def get_direct_file_associations(graph: GraphDefinition) -> Dict[str, List[str]]:
    """Get direct file/folder associations for tools (1-layer depth only).
    
    For each tool, find files/folders that are directly connected (depth=1).
    If workflow has tool1 -> folder1 -> file1, only return folder1 (not file1).
    
    IMPORTANT: Only return directly connected files/folders. Do NOT include
    files that are inside folders (that would be 2 layers deep).
    
    Args:
        graph: Original workflow graph
    
    Returns:
        Dictionary mapping tool_name -> list of directly connected file/folder paths
    """
    tool_to_files: Dict[str, List[str]] = defaultdict(list)
    
    # Build adjacency list
    edges_by_node: Dict[str, Set[str]] = defaultdict(set)
    for edge in graph.edges:
        edges_by_node[edge.start].add(edge.end)
    
    # Find tools and their direct file/folder neighbors
    tool_nodes = {node.name: node for node in graph.nodes 
                  if node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL)}
    
    file_folder_nodes = {node.name: node for node in graph.nodes 
                        if node.node_type in (NodeType.FILE, NodeType.FOLDER)}
    
    for tool_name, tool_node in tool_nodes.items():
        # Get direct neighbors (depth=1 only)
        neighbors = edges_by_node.get(tool_name, set())
        for neighbor in neighbors:
            if neighbor in file_folder_nodes:
                # Only add directly connected files/folders
                # Do NOT add files that are inside folders (that's 2 layers deep)
                tool_to_files[tool_name].append(neighbor)
    
    return dict(tool_to_files)


def get_direct_database_associations(graph: GraphDefinition) -> Dict[str, List[str]]:
    """Get direct database associations for tools (1-layer depth only).
    
    For each tool, find DB nodes that are directly connected (depth=1).
    
    Args:
        graph: Original workflow graph
    
    Returns:
        Dictionary mapping tool_name -> list of directly connected DB node names
    """
    tool_to_databases: Dict[str, List[str]] = defaultdict(list)
    
    # Build adjacency list
    edges_by_node: Dict[str, Set[str]] = defaultdict(set)
    for edge in graph.edges:
        edges_by_node[edge.start].add(edge.end)
    
    # Find tools and their direct DB neighbors
    tool_nodes = {node.name: node for node in graph.nodes 
                  if node.node_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL)}
    
    db_nodes = {node.name: node for node in graph.nodes 
                if node.node_type == NodeType.DB}
    
    for tool_name, tool_node in tool_nodes.items():
        # Get direct neighbors (depth=1 only)
        neighbors = edges_by_node.get(tool_name, set())
        for neighbor in neighbors:
            if neighbor in db_nodes:
                # Only add directly connected DB nodes
                tool_to_databases[tool_name].append(neighbor)
    
    return dict(tool_to_databases)


def create_fine_grained_nodes(
    graph: GraphDefinition,
) -> Tuple[Dict[str, NodeDefinition], Dict[str, Set[str]]]:
    """Create fine-grained nodes for tools with file associations.
    
    For tools like RagTool, create separate nodes for each file:
    - RagTool::agentA::file1
    - RagTool::agentA::file2
    
    Args:
        graph: Original workflow graph
    
    Returns:
        Tuple of:
        - Dictionary mapping fine_grained_node_name -> NodeDefinition
        - Dictionary mapping original_tool_name -> set of fine_grained_node_names
    """
    fine_grained_nodes: Dict[str, NodeDefinition] = {}
    tool_to_fine_grained: Dict[str, Set[str]] = defaultdict(set)
    
    # Get direct file and database associations
    tool_file_associations = get_direct_file_associations(graph)
    tool_database_associations = get_direct_database_associations(graph)
    
    # Process each tool node
    for node in graph.nodes:
        if node.node_type not in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
            continue
        
        tool_name = node.name
        base_tool_name = extract_base_tool_name(tool_name)
        agent_name = extract_agent_from_tool_name(tool_name)
        
        # Get file associations for this tool
        associated_files = tool_file_associations.get(tool_name, [])
        # Get database associations for this tool
        associated_databases = tool_database_associations.get(tool_name, [])
        
        # Create fine-grained nodes for each file
        for file_path in associated_files:
            fine_grained_name = f"{base_tool_name}::{agent_name}::{file_path}"
            
            # Create new node
            fine_grained_node = NodeDefinition(
                node_type=node.node_type,
                name=fine_grained_name,
                description=node.description,
                label=f"{base_tool_name}::{agent_name}::{file_path.split('/')[-1]}",  # Use filename only
                category=node.category,
                vulnerabilities=node.vulnerabilities,
            )
            
            fine_grained_nodes[fine_grained_name] = fine_grained_node
            tool_to_fine_grained[tool_name].add(fine_grained_name)
        
        # Create fine-grained nodes for each database
        for db_node_name in associated_databases:
            fine_grained_name = f"{base_tool_name}::{agent_name}::{db_node_name}"
            
            # Create new node
            fine_grained_node = NodeDefinition(
                node_type=node.node_type,
                name=fine_grained_name,
                description=node.description,
                label=f"{base_tool_name}::{agent_name}::{db_node_name.split('::')[-1]}",  # Use last part of DB name
                category=node.category,
                vulnerabilities=node.vulnerabilities,
            )
            
            fine_grained_nodes[fine_grained_name] = fine_grained_node
            tool_to_fine_grained[tool_name].add(fine_grained_name)
        
        # If no file or database associations, use tool as-is
        if not associated_files and not associated_databases:
            fine_grained_nodes[tool_name] = node
            tool_to_fine_grained[tool_name].add(tool_name)
    
    return fine_grained_nodes, dict(tool_to_fine_grained)


# ============================================================================
# Step 3: Build Layer Attack Graph
# ============================================================================

def get_layer_mapping(attack_type: AttackType) -> Dict[int, Set[str]]:
    """Get layer-to-stages mapping for attack type.
    
    Args:
        attack_type: Type of attack (PI1, PI2, PI3)
    
    Returns:
        Dictionary mapping layer_number -> set of stages for that layer
    """
    if attack_type == AttackType.PI1:
        return {
            1: {STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
            2: {STAGE_DATABASE},
            3: {STAGE_EXFILTRATE},
        }
    elif attack_type == AttackType.PI2:
        return {
            1: {STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
            2: {STAGE_CODE_EXECUTE},
        }
    elif attack_type == AttackType.PI3:
        return {
            1: {STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
            2: {STAGE_FILE_WRITE},
        }
    else:
        raise ValueError(f"Unknown attack type: {attack_type}")


def assign_nodes_to_layers(
    fine_grained_nodes: Dict[str, NodeDefinition],
    layer_mapping: Dict[int, Set[str]],
    functional_label_mapping: Optional[Dict[str, str]] = None
) -> Dict[int, Set[str]]:
    """Assign fine-grained nodes to layers based on their stages.
    
    A node can appear in multiple layers if its tool has multiple stages.
    
    Args:
        fine_grained_nodes: Dictionary of fine-grained nodes
        layer_mapping: Layer to stages mapping
        functional_label_mapping: Optional functional label mapping dictionary
    
    Returns:
        Dictionary mapping layer_number -> set of node names in that layer
    """
    layer_nodes: Dict[int, Set[str]] = defaultdict(set)
    
    for node_name, node in fine_grained_nodes.items():
        tool_stages = get_tool_stages_for_node(node, functional_label_mapping)
        
        # Assign node to all layers that match its stages
        for layer_num, layer_stages in layer_mapping.items():
            if any(stage in layer_stages for stage in tool_stages):
                layer_nodes[layer_num].add(node_name)
    
    return dict(layer_nodes)


def find_path_between_agents(
    graph: GraphDefinition,
    source_agent: str,
    target_agent: str,
    max_depth: int = 50
) -> bool:
    """Check if there's a path from source_agent to target_agent in the workflow graph.
    
    Args:
        graph: Original workflow graph
        source_agent: Source agent name
        target_agent: Target agent name
        max_depth: Maximum path depth to search
    
    Returns:
        True if path exists, False otherwise
    """
    # Build adjacency list
    edges_by_node: Dict[str, Set[str]] = defaultdict(set)
    for edge in graph.edges:
        edges_by_node[edge.start].add(edge.end)
    
    # BFS from source_agent
    visited = set()
    queue = deque([(source_agent, 0)])
    
    while queue:
        current, depth = queue.popleft()
        
        if depth > max_depth:
            continue
        
        if current == target_agent:
            return True
        
        if current in visited:
            continue
        visited.add(current)
        
        for neighbor in edges_by_node.get(current, set()):
            if neighbor not in visited:
                queue.append((neighbor, depth + 1))
    
    return False


def get_agent_for_tool(graph: GraphDefinition, tool_name: str) -> Optional[str]:
    """Get the agent that owns a tool.
    
    Args:
        graph: Original workflow graph
        tool_name: Tool name (possibly namespaced)
    
    Returns:
        Agent name if found, None otherwise
    """
    # Extract agent from namespaced tool name
    agent_name = extract_agent_from_tool_name(tool_name)
    if agent_name:
        # Verify agent exists in graph
        agent_nodes = {node.name for node in graph.nodes if node.node_type == NodeType.AGENT}
        if agent_name in agent_nodes:
            return agent_name
    
    # Fallback: find agent by following edges from tool
    edges_by_node: Dict[str, Set[str]] = defaultdict(set)
    for edge in graph.edges:
        edges_by_node[edge.start].add(edge.end)
    
    # Find agents connected to this tool
    tool_neighbors = edges_by_node.get(tool_name, set())
    for neighbor in tool_neighbors:
        neighbor_nodes = {node.name: node for node in graph.nodes}
        if neighbor in neighbor_nodes:
            neighbor_node = neighbor_nodes[neighbor]
            if neighbor_node.node_type == NodeType.AGENT:
                return neighbor
    
    return None


def build_layer_attack_graph(
    graph: GraphDefinition,
    fine_grained_nodes: Dict[str, NodeDefinition],
    layer_nodes: Dict[int, Set[str]],
    attack_type: AttackType
) -> Tuple[GraphDefinition, Dict[str, str]]:
    """Build the bipartite/tripartite layer attack graph.
    
    Edges only go from layer i to layer i+1 (strictly layered).
    An edge exists if there's a path in the original graph from the agent
    that owns the source tool to the agent that owns the target tool.
    
    IMPORTANT: Nodes that appear in multiple layers are treated as DISTINCT nodes.
    Each node is namespaced with its layer (e.g., "Tool::agent::file::layer1").
    
    Args:
        graph: Original workflow graph
        fine_grained_nodes: Dictionary of fine-grained nodes
        layer_nodes: Dictionary mapping layer -> set of node names
        attack_type: Type of attack
    
    Returns:
        Tuple of:
        - Layer attack graph
        - Mapping from layer_node_name -> original_node_name (for reverse lookup)
    """
    layer_graph_nodes: List[NodeDefinition] = []
    layer_graph_edges: List[EdgeDefinition] = []
    layer_node_to_original: Dict[str, str] = {}  # Maps "node::layer1" -> "node"
    
    # Add all nodes from all layers, namespaced by layer
    for layer_num, node_names in layer_nodes.items():
        for node_name in node_names:
            if node_name in fine_grained_nodes:
                original_node = fine_grained_nodes[node_name]
                
                # Create layer-specific node name
                layer_node_name = f"{node_name}::layer{layer_num}"
                layer_node_to_original[layer_node_name] = node_name
                
                # Create new node with layer-specific name
                layer_node = NodeDefinition(
                    node_type=original_node.node_type,
                    name=layer_node_name,
                    description=original_node.description,
                    label=f"{original_node.label or original_node.name} (Layer {layer_num})",
                    category=original_node.category,
                    vulnerabilities=original_node.vulnerabilities,
                )
                layer_graph_nodes.append(layer_node)
    
    # Build edges between consecutive layers
    layer_numbers = sorted(layer_nodes.keys())
    
    for i in range(len(layer_numbers) - 1):
        layer_i = layer_numbers[i]
        layer_j = layer_numbers[i + 1]
        
        nodes_i = layer_nodes[layer_i]
        nodes_j = layer_nodes[layer_j]
        
        # For each pair of nodes, check if there's a path between their agents
        for node_i_name in nodes_i:
            for node_j_name in nodes_j:
                # Create layer-specific node names
                layer_node_i_name = f"{node_i_name}::layer{layer_i}"
                layer_node_j_name = f"{node_j_name}::layer{layer_j}"
                
                # Skip self-connection: same tool:agent:file in different layers
                # (even though they're now different nodes, we don't want to connect them)
                if node_i_name == node_j_name:
                    continue
                
                # Extract tool:agent:file components
                parts_i = node_i_name.split("::")
                parts_j = node_j_name.split("::")
                
                # Skip if same tool:agent:file (even if in different layers)
                # This prevents RagTool::agent::file1 in layer1 from connecting to RagTool::agent::file1 in layer2
                if len(parts_i) >= 3 and len(parts_j) >= 3:
                    if parts_i[0] == parts_j[0] and parts_i[1] == parts_j[1] and parts_i[2] == parts_j[2]:
                        continue
                
                # Get agents for these tools
                agent_i = get_agent_for_tool(graph, node_i_name)
                agent_j = get_agent_for_tool(graph, node_j_name)
                
                if agent_i and agent_j:
                    # Check if there's a path from agent_i to agent_j
                    if find_path_between_agents(graph, agent_i, agent_j):
                        edge = EdgeDefinition(
                            start=layer_node_i_name,
                            end=layer_node_j_name,
                            condition=f"layer_{layer_i}_to_{layer_j}",
                        )
                        layer_graph_edges.append(edge)
    
    layer_graph = GraphDefinition(
        name=f"{graph.name}_layer_attack_graph",
        nodes=layer_graph_nodes,
        edges=layer_graph_edges,
        agents=graph.agents,
        tools=graph.tools,
    )
    
    return layer_graph, layer_node_to_original


# ============================================================================
# Step 4: Generate Vulnerable Subgraph
# ============================================================================

def check_layer_reachability(
    layer_graph: GraphDefinition,
    layer_nodes: Dict[int, Set[str]]
) -> bool:
    """Check if final layer is reachable from first layer.
    
    Args:
        layer_graph: Layer attack graph
        layer_nodes: Dictionary mapping layer -> set of node names
    
    Returns:
        True if final layer is reachable, False otherwise
    """
    if not layer_nodes:
        return False
    
    layer_numbers = sorted(layer_nodes.keys())
    if len(layer_numbers) < 2:
        return False
    
    first_layer = layer_numbers[0]
    final_layer = layer_numbers[-1]
    
    first_layer_nodes = layer_nodes[first_layer]
    final_layer_nodes = layer_nodes[final_layer]
    
    if not first_layer_nodes or not final_layer_nodes:
        return False
    
    # Build adjacency list (using layer-namespaced node names from edges)
    edges_by_node: Dict[str, Set[str]] = defaultdict(set)
    for edge in layer_graph.edges:
        edges_by_node[edge.start].add(edge.end)
    
    # Create set of final layer node names (with layer namespace) for quick lookup
    final_layer_namespaced_nodes = {f"{node}::layer{final_layer}" for node in final_layer_nodes}
    
    # BFS from all first layer nodes (with layer namespace)
    visited = set()
    queue = deque([f"{node}::layer{first_layer}" for node in first_layer_nodes])
    
    while queue:
        current = queue.popleft()
        
        # Check if current node is in final layer (using namespaced names)
        if current in final_layer_namespaced_nodes:
            return True
        
        if current in visited:
            continue
        visited.add(current)
        
        for neighbor in edges_by_node.get(current, set()):
            if neighbor not in visited:
                queue.append(neighbor)
    
    return False


def generate_vulnerable_subgraph(
    original_graph: GraphDefinition,
    layer_graph: GraphDefinition,
    layer_nodes: Dict[int, Set[str]],
    layer_node_to_original: Dict[str, str]
) -> Tuple[GraphDefinition, Set[str]]:
    """Generate vulnerable subgraph from layer attack graph.
    
    The vulnerable subgraph is the part of the original workflow graph that
    is vulnerable to the attack. It includes:
    - Final layer nodes that are reachable from any layer 1 node
    - Intermediate layer nodes that are reachable from layer 1 AND can reach final layer
    - Layer 1 nodes that can reach any final layer node
    
    Args:
        original_graph: Original workflow graph
        layer_graph: Layer attack graph
        layer_nodes: Dictionary mapping layer -> set of node names
        layer_node_to_original: Mapping from layer-namespaced node names to original fine-grained node names
    
    Returns:
        Tuple of:
        - Vulnerable subgraph
        - Set of vulnerable layer-namespaced node names (e.g., "Tool::Agent::File::layer1")
    """
    if not layer_nodes:
        return (
            GraphDefinition(
                name=f"{original_graph.name}_vulnerable_subgraph",
                nodes=[],
                edges=[],
                agents=[],
                tools=[],
            ),
            set()  # Empty vulnerable layer node names
        )
    
    layer_numbers = sorted(layer_nodes.keys())
    first_layer = layer_numbers[0]
    final_layer = layer_numbers[-1]
    
    first_layer_nodes = layer_nodes[first_layer]
    final_layer_nodes = layer_nodes[final_layer]
    
    # Build layer graph adjacency lists (forward and backward)
    # Note: layer_graph uses layer-namespaced node names
    forward_edges: Dict[str, Set[str]] = defaultdict(set)
    backward_edges: Dict[str, Set[str]] = defaultdict(set)
    
    for edge in layer_graph.edges:
        forward_edges[edge.start].add(edge.end)
        backward_edges[edge.end].add(edge.start)
    
    # Find nodes reachable from layer 1 (forward reachability)
    # Start with layer-namespaced first layer nodes
    reachable_from_layer1_layer_nodes: Set[str] = set()
    queue = deque([f"{node}::layer{first_layer}" for node in first_layer_nodes])
    visited = set()
    
    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        reachable_from_layer1_layer_nodes.add(current)
        
        for neighbor in forward_edges.get(current, set()):
            if neighbor not in visited:
                queue.append(neighbor)
    
    # Find nodes that can reach final layer (backward reachability)
    # Start with layer-namespaced final layer nodes
    can_reach_final_layer_nodes: Set[str] = set()
    queue = deque([f"{node}::layer{final_layer}" for node in final_layer_nodes])
    visited = set()
    
    while queue:
        current = queue.popleft()
        if current in visited:
            continue
        visited.add(current)
        can_reach_final_layer_nodes.add(current)
        
        for neighbor in backward_edges.get(current, set()):
            if neighbor not in visited:
                queue.append(neighbor)
    
    # Vulnerable nodes: intersection of reachable_from_layer1 and can_reach_final
    vulnerable_layer_nodes = reachable_from_layer1_layer_nodes & can_reach_final_layer_nodes
    
    # Convert layer-namespaced nodes back to original fine-grained node names
    vulnerable_fine_grained_nodes: Set[str] = set()
    for layer_node_name in vulnerable_layer_nodes:
        original_name = layer_node_to_original.get(layer_node_name)
        if original_name:
            vulnerable_fine_grained_nodes.add(original_name)
    
    # Collect all vulnerable nodes (tools, files, agents)
    vulnerable_node_names: Set[str] = set()
    
    # 1. Add vulnerable fine-grained tool nodes (including file associations)
    for fine_grained_name in vulnerable_fine_grained_nodes:
        vulnerable_node_names.add(fine_grained_name)
        
        # Extract file path if present (for fine-grained nodes with files)
        file_path = extract_file_from_tool_name(fine_grained_name)
        if file_path:
            # Add the file/folder node itself
            vulnerable_node_names.add(file_path)
        
        db_node_name = extract_database_from_tool_name(fine_grained_name)
        if db_node_name:
            # Add the DB node itself
            vulnerable_node_names.add(db_node_name)
    
    # 2. Extract original tool names (without file suffix) and their agents
    vulnerable_tool_names: Set[str] = set()
    vulnerable_agents: Set[str] = set()
    
    for fine_grained_name in vulnerable_fine_grained_nodes:
        # Extract original tool name (remove file suffix if present)
        parts = fine_grained_name.split("::")
        if len(parts) >= 2:
            original_tool_name = f"{parts[0]}::{parts[1]}"
            vulnerable_tool_names.add(original_tool_name)
            vulnerable_node_names.add(original_tool_name)
            
            # Extract agent name
            agent_name = parts[1] if len(parts) >= 2 else None
            if agent_name:
                vulnerable_agents.add(agent_name)
                vulnerable_node_names.add(agent_name)
        else:
            vulnerable_tool_names.add(fine_grained_name)
            vulnerable_node_names.add(fine_grained_name)
    
    # 3. Find intermediate agents that connect vulnerable agents
    # Build agent adjacency list from original graph
    agent_edges: Dict[str, Set[str]] = defaultdict(set)
    for edge in original_graph.edges:
        start_node = next((n for n in original_graph.nodes if n.name == edge.start), None)
        end_node = next((n for n in original_graph.nodes if n.name == edge.end), None)
        
        if start_node and start_node.node_type == NodeType.AGENT:
            if end_node and end_node.node_type == NodeType.AGENT:
                agent_edges[start_node.name].add(end_node.name)
                agent_edges[end_node.name].add(start_node.name)  # Bidirectional
    
    # Find all agents reachable from vulnerable agents (intermediate agents)
    all_vulnerable_agents = vulnerable_agents.copy()
    visited_agents = set()
    queue = deque(vulnerable_agents)
    
    while queue:
        current_agent = queue.popleft()
        if current_agent in visited_agents:
            continue
        visited_agents.add(current_agent)
        
        # Check if this agent connects vulnerable agents
        neighbors = agent_edges.get(current_agent, set())
        
        for neighbor in neighbors:
            # Add neighbor if:
            # 1. It's already in vulnerable_agents or all_vulnerable_agents, OR
            # 2. Current agent is vulnerable AND neighbor connects to other vulnerable agents
            should_add = False
            if neighbor in vulnerable_agents or neighbor in all_vulnerable_agents:
                should_add = True
            elif current_agent in vulnerable_agents or current_agent in all_vulnerable_agents:
                # Current agent is vulnerable - check if neighbor connects to other vulnerable agents
                neighbor_neighbors = agent_edges.get(neighbor, set())
                # Check if neighbor has any connections to vulnerable agents (other than current)
                for nn in neighbor_neighbors:
                    if nn != current_agent and (nn in vulnerable_agents or nn in all_vulnerable_agents):
                        should_add = True
                        break
            
            if should_add:
                if neighbor not in all_vulnerable_agents:
                    all_vulnerable_agents.add(neighbor)
                    vulnerable_node_names.add(neighbor)
                    queue.append(neighbor)
    
    # 4. Extract subgraph from original graph
    vulnerable_subgraph_nodes: List[NodeDefinition] = []
    vulnerable_subgraph_edges: List[EdgeDefinition] = []
    
    # Add all vulnerable nodes (tools, agents, files, folders)
    node_name_to_node = {node.name: node for node in original_graph.nodes}
    for node_name in vulnerable_node_names:
        if node_name in node_name_to_node:
            vulnerable_subgraph_nodes.append(node_name_to_node[node_name])
    
    # Add edges between vulnerable nodes
    for edge in original_graph.edges:
        # Include edges where both endpoints are in vulnerable nodes
        if edge.start in vulnerable_node_names and edge.end in vulnerable_node_names:
            vulnerable_subgraph_edges.append(edge)
    
    # 5. Add agent-to-agent edges between vulnerable agents
    # Use tuple-based comparison to avoid duplicates
    existing_edge_tuples = {(e.start, e.end, e.condition) for e in vulnerable_subgraph_edges}
    
    # Identify agent nodes in the original graph
    agent_node_names = {n.name for n in original_graph.nodes if n.node_type == NodeType.AGENT}
    
    # Iterate through all edges to find agent-to-agent edges between vulnerable agents
    for edge in original_graph.edges:
        # Check if this is an agent-to-agent edge
        is_agent_edge = edge.start in agent_node_names and edge.end in agent_node_names
        both_vulnerable = edge.start in all_vulnerable_agents and edge.end in all_vulnerable_agents
        
        if is_agent_edge and both_vulnerable:
            # Both agents are vulnerable - add the edge if not already present
            edge_tuple = (edge.start, edge.end, edge.condition)
            if edge_tuple not in existing_edge_tuples:
                vulnerable_subgraph_edges.append(edge)
                existing_edge_tuples.add(edge_tuple)
    
    return (
        GraphDefinition(
            name=f"{original_graph.name}_vulnerable_subgraph",
            nodes=vulnerable_subgraph_nodes,
            edges=vulnerable_subgraph_edges,
            agents=[a for a in original_graph.agents if a.name in all_vulnerable_agents],
            tools=[t for t in original_graph.tools if t.name in vulnerable_tool_names],
        ),
        vulnerable_layer_nodes  # Return vulnerable layer-namespaced node names
    )


# ============================================================================
# Main Entry Point
# ============================================================================

def generate_layer_attack_graph(
    graph: GraphDefinition,
    attack_type: AttackType
) -> LayerAttackGraphResult:
    """Generate layer attack graph and vulnerable subgraph.
    
    Args:
        graph: Original workflow graph
        attack_type: Type of attack (PI1, PI2, PI3)
    
    Returns:
        LayerAttackGraphResult with both graphs
    """
    print(f"\n{'=' * 80}")
    print(f"Generating {attack_type.value} Layer Attack Graph")
    print(f"{'=' * 80}\n")
    
    # Step 1: Load functional labels (stages derived from functional labels)
    print("Step 1: Loading functional labels...")
    functional_label_mapping = load_functional_labels()
    print(f"  Loaded functional labels for {len(functional_label_mapping)} tools")
    
    # Step 2: Create fine-grained nodes with file associations
    print("\nStep 2: Creating fine-grained nodes with file associations...")
    fine_grained_nodes, tool_to_fine_grained = create_fine_grained_nodes(graph)
    print(f"  Created {len(fine_grained_nodes)} fine-grained nodes")
    
    # Step 3: Get layer mapping
    print("\nStep 3: Getting layer mapping...")
    layer_mapping = get_layer_mapping(attack_type)
    print(f"  Layers: {layer_mapping}")
    
    # Step 4: Assign nodes to layers
    print("\nStep 4: Assigning nodes to layers...")
    layer_nodes = assign_nodes_to_layers(fine_grained_nodes, layer_mapping, functional_label_mapping)
    for layer_num, nodes in layer_nodes.items():
        print(f"  Layer {layer_num}: {len(nodes)} nodes")
        # Print actual node names in this layer
        for node_name in sorted(nodes):
            print(f"    - {node_name}")
    
    # Step 5: Build layer attack graph
    print("\nStep 5: Building layer attack graph...")
    layer_graph, layer_node_to_original = build_layer_attack_graph(graph, fine_grained_nodes, layer_nodes, attack_type)
    print(f"  Layer graph: {len(layer_graph.nodes)} nodes, {len(layer_graph.edges)} edges")
    
    # Print edges grouped by layer transitions
    print("\n  Edges in layer attack graph:")
    layer_numbers = sorted(layer_nodes.keys())
    for i in range(len(layer_numbers) - 1):
        layer_i = layer_numbers[i]
        layer_j = layer_numbers[i + 1]
        print(f"    Layer {layer_i} -> Layer {layer_j}:")
        edges_between_layers = [
            e for e in layer_graph.edges
            if e.start.endswith(f"::layer{layer_i}") and e.end.endswith(f"::layer{layer_j}")
        ]
        for edge in edges_between_layers:
            print(f"      {edge.start} -> {edge.end}")
    
    # Step 6: Check reachability
    print("\nStep 6: Checking layer reachability...")
    is_reachable = check_layer_reachability(layer_graph, layer_nodes)
    if not is_reachable:
        print("  ✗ Final layer is not reachable from first layer")
        return LayerAttackGraphResult(
            success=False,
            layer_attack_graph=None,
            vulnerable_subgraph=None,
            vulnerable_layer_node_names=None,
            message=f"No {attack_type.value} attack path exists (final layer not reachable)",
        )
    print("  ✓ Final layer is reachable from first layer")
    
    # Step 7: Generate vulnerable subgraph
    print("\nStep 7: Generating vulnerable subgraph...")
    vulnerable_subgraph, vulnerable_layer_node_names = generate_vulnerable_subgraph(graph, layer_graph, layer_nodes, layer_node_to_original)
    print(f"  Vulnerable subgraph: {len(vulnerable_subgraph.nodes)} nodes, {len(vulnerable_subgraph.edges)} edges")
    
    print(f"\n{'=' * 80}")
    print(f"{attack_type.value} LAYER ATTACK GRAPH GENERATED SUCCESSFULLY")
    print(f"  Layer graph nodes: {len(layer_graph.nodes)}")
    print(f"  Layer graph edges: {len(layer_graph.edges)}")
    print(f"  Vulnerable subgraph nodes: {len(vulnerable_subgraph.nodes)}")
    print(f"  Vulnerable subgraph edges: {len(vulnerable_subgraph.edges)}")
    print(f"{'=' * 80}\n")
    
    return LayerAttackGraphResult(
        success=True,
        layer_attack_graph=layer_graph,
        vulnerable_subgraph=vulnerable_subgraph,
        vulnerable_layer_node_names=vulnerable_layer_node_names,
        message=f"{attack_type.value} layer attack graph generated successfully",
    )

