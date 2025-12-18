"""Attack graph generator for CrewAI prompt injection vulnerability analysis.

This module implements a multi-phase attack graph analysis that identifies potential
attack chains through entry points, database pivots, and exfiltration/impact stages.
"""

from __future__ import annotations

import json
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

# Constants for edge direction transformations
EDGE_DIRECTION_KEEP = "keep"
EDGE_DIRECTION_REVERSE = "reverse"
EDGE_DIRECTION_BIDIRECTIONAL = "bidirectional"

# Constants for path finding
MAX_PATH_DEPTH = 50
STAGE_SEPARATOR = "\nSTAGE:"

# Constants for edge labels
EDGE_LABEL_CALL_TOOL = "callTool"
EDGE_LABEL_RETURN_ANS = "returnAns"
EDGE_LABEL_CAN_TALK = "canTalk"


class AttackType(str, Enum):
    """Types of prompt injection attacks."""
    PI1 = "PI1"  # Entry -> Database -> Impact/Exfiltration
    PI2 = "PI2"  # Entry -> Code Execute
    PI3 = "PI3"  # Entry -> File Write


@dataclass
class AttackPhase:
    """Configuration for a single attack phase."""
    name: str
    target_stages: Set[str]
    edge_direction: str
    dependency_phase: Optional[int]  # Which phase this depends on (None for Phase 1)


@dataclass
class AttackGraphResult:
    """Result of attack graph generation."""
    success: bool
    attack_graph: Optional[GraphDefinition]
    phase_agents: Dict[int, Set[str]]  # Map phase number to agent names
    message: str


# ============================================================================
# Step 1: Load Vulnerability Stages and Label Nodes
# ============================================================================

def load_vulnerability_stages() -> Dict[str, str]:
    """Load tool vulnerability stage mappings from JSON.
    
    Returns:
        Dictionary mapping tool names to vulnerability stages.
        Returns empty dict if file cannot be loaded.
    """
    try:
        json_path = resources.files("agentic_radar.analysis.crewai").joinpath(
            "tool_vul_stage.json"
        )
        json_text = json_path.read_text()
        return json.loads(json_text)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"Warning: Error loading tool_vul_stage.json: {e}")
        return {}


def label_nodes_with_stages(graph: GraphDefinition) -> GraphDefinition:
    """Add vulnerability stage labels to predefined tool nodes.
    
    Stages are stored in the node description as "STAGE:<stage_name>".
    
    Args:
        graph: Original graph definition
    
    Returns:
        Graph with stage labels added to tool nodes
    """
    stage_mapping = load_vulnerability_stages()
    labeled_graph = deepcopy(graph)
    
    for node in labeled_graph.nodes:
        if node.node_type == NodeType.TOOL:
            # Extract base tool name (strip ::agent_name suffix if present)
            base_name = node.name.split("::")[0]
            stage = stage_mapping.get(base_name, STAGE_DEFAULT)
            
            # Append stage to description
            current_description = node.description or ""
            node.description = f"{current_description}{STAGE_SEPARATOR}{stage}".strip()
    
    return labeled_graph


def get_node_stage(node: NodeDefinition) -> Optional[str]:
    """Extract vulnerability stage from node description.
    
    Args:
        node: Node to extract stage from
    
    Returns:
        Stage string if found, None otherwise
    """
    if not node.description or STAGE_SEPARATOR not in node.description:
        return None
    
    return node.description.split(STAGE_SEPARATOR)[-1].strip()


# ============================================================================
# Step 2: Enumerate Agent Subgraphs
# ============================================================================

def disconnect_agent_connections(graph: GraphDefinition) -> GraphDefinition:
    """Create a copy of graph with all agent-to-agent edges removed.
    
    This is used to enumerate isolated agent subgraphs before reconnecting
    them along attack paths.
    
    Args:
        graph: Original graph
    
    Returns:
        Graph without agent-to-agent connections
    """
    disconnected = deepcopy(graph)
    agent_names = {n.name for n in graph.nodes if n.node_type == NodeType.AGENT}
    
    # Separate agent-to-agent edges from other edges
    removed_edges: List[Tuple[str, str, Optional[str]]] = []
    kept_edges: List[EdgeDefinition] = []
    
    for edge in graph.edges:
        is_agent_to_agent = (
            edge.start in agent_names and 
            edge.end in agent_names
        )
        
        if is_agent_to_agent:
            removed_edges.append((edge.start, edge.end, edge.condition))
        else:
            kept_edges.append(edge)
    
    disconnected.edges = kept_edges
    
    # Log removed edges
    if removed_edges:
        print(f"  Removed {len(removed_edges)} agent-to-agent connection(s):")
        for start, end, condition in removed_edges:
            condition_str = f" ({condition})" if condition else ""
            print(f"    {start} -> {end}{condition_str}")
    else:
        print("  No agent-to-agent connections found to remove")
    
    return disconnected


def enumerate_agent_subgraphs(graph: GraphDefinition) -> Dict[str, GraphDefinition]:
    """Create isolated subgraphs for each agent.
    
    Args:
        graph: Disconnected graph (no agent-agent edges)
    
    Returns:
        Dictionary mapping agent name to its subgraph
    """
    agent_subgraphs: Dict[str, GraphDefinition] = {}
    
    for node in graph.nodes:
        if node.node_type != NodeType.AGENT:
            continue
        
        agent_name = node.name
        reachable_nodes = get_reachable_nodes(graph, agent_name)
        
        # Build subgraph with only reachable nodes
        subgraph_nodes = [n for n in graph.nodes if n.name in reachable_nodes]
        subgraph_edges = [
            e for e in graph.edges
            if e.start in reachable_nodes and e.end in reachable_nodes
        ]
        
        agent_subgraphs[agent_name] = GraphDefinition(
            name=f"{graph.name}_agent_{agent_name}",
            nodes=subgraph_nodes,
            edges=subgraph_edges,
            agents=graph.agents,
            tools=graph.tools,
        )
    
    return agent_subgraphs


def get_reachable_nodes(graph: GraphDefinition, start_node: str) -> Set[str]:
    """Find all nodes reachable from a start node via bidirectional BFS.
    
    Args:
        graph: Graph to traverse
        start_node: Starting node name
    
    Returns:
        Set of reachable node names (including start node)
    """
    # Build bidirectional adjacency list
    adjacency: Dict[str, Set[str]] = {}
    for edge in graph.edges:
        adjacency.setdefault(edge.start, set()).add(edge.end)
        adjacency.setdefault(edge.end, set()).add(edge.start)
    
    # BFS traversal
    visited: Set[str] = set()
    queue: List[str] = [start_node]
    
    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        
        visited.add(current)
        
        # Add unvisited neighbors to queue
        for neighbor in adjacency.get(current, set()):
            if neighbor not in visited:
                queue.append(neighbor)
    
    return visited


# ============================================================================
# Helper Functions: Path Finding and Minimal Subgraph Extraction
# ============================================================================

def find_all_paths_to_stage_tools(
    graph: GraphDefinition,
    agent_name: str,
    target_stages: Set[str],
) -> Set[str]:
    """Find all nodes on paths from agent to tools with specific stages.
    
    Uses BFS from agent to find all reachable nodes, then filters to only
    include nodes that are on paths to target tools.
    
    Args:
        graph: Graph to search
        agent_name: Starting agent name
        target_stages: Set of target vulnerability stages
    
    Returns:
        Set of node names on paths from agent to target tools
    """
    # Build adjacency list (bidirectional)
    adjacency: Dict[str, Set[str]] = {}
    for edge in graph.edges:
        adjacency.setdefault(edge.start, set()).add(edge.end)
        adjacency.setdefault(edge.end, set()).add(edge.start)
    
    # Find all tools with target stages
    target_tools: Set[str] = set()
    for node in graph.nodes:
        stage = get_node_stage(node)
        if stage in target_stages:
            target_tools.add(node.name)
    
    if not target_tools:
        return {agent_name}  # Return just the agent if no target tools found
    
    # Find all nodes reachable from agent
    all_reachable = get_reachable_nodes(graph, agent_name)
    
    # For each target tool, find nodes on paths from agent to that tool
    nodes_on_paths: Set[str] = {agent_name}
    
    for target_tool in target_tools:
        if target_tool not in all_reachable:
            continue
        
        # Find all nodes on paths from agent to this target tool
        path_nodes = find_path_nodes_bidirectional(agent_name, target_tool, adjacency, all_reachable)
        nodes_on_paths.update(path_nodes)
    
    return nodes_on_paths


def find_path_nodes_bidirectional(
    start: str,
    target: str,
    adjacency: Dict[str, Set[str]],
    reachable_nodes: Set[str],
) -> Set[str]:
    """Find all nodes on paths from start to target using BFS.
    
    Explores all paths to find all intermediate nodes that connect
    the start node to the target node.
    
    Args:
        start: Starting node name
        target: Target node name
        adjacency: Pre-built bidirectional adjacency list
        reachable_nodes: Set of nodes known to be reachable from start
    
    Returns:
        Set of node names on paths from start to target
    """
    if start == target:
        return {start}
    
    if target not in reachable_nodes:
        return {start}
    
    # Use BFS to find all paths from start to target
    # Collect all nodes on any path to the target
    all_path_nodes: Set[str] = {start}
    visited_at_depth: Dict[str, int] = {}  # Track minimum depth at which node was visited
    queue: List[Tuple[str, List[str]]] = [(start, [start])]  # (node, path)
    
    while queue:
        current, path = queue.pop(0)
        depth = len(path) - 1
        
        if current == target:
            # Found a path, add all nodes on this path
            all_path_nodes.update(path)
            continue
        
        # Skip if we've already visited this node at a shorter or equal depth
        # This allows finding alternative paths but prevents infinite loops
        if current in visited_at_depth and visited_at_depth[current] <= depth:
            continue
        
        if depth >= MAX_PATH_DEPTH:
            continue
        
        visited_at_depth[current] = depth
        
        for neighbor in adjacency.get(current, set()):
            if neighbor in reachable_nodes and neighbor not in path:  # Avoid cycles in current path
                queue.append((neighbor, path + [neighbor]))
    
    # Always include start, and target if we found a path
    if target in all_path_nodes:
        all_path_nodes.add(target)
    
    return all_path_nodes


def extract_minimal_subgraph(
    graph: GraphDefinition,
    agent_name: str,
    target_stages: Set[str],
    original_graph: Optional[GraphDefinition] = None,
) -> Optional[GraphDefinition]:
    """Extract minimal subgraph containing only paths from agent to tools with target stages.
    
    Also adds back agent-to-agent edges from the original graph.
    
    Args:
        graph: Original graph (may be disconnected)
        agent_name: Agent name
        target_stages: Set of target vulnerability stages
        original_graph: Original full graph with agent-to-agent edges (if None, uses graph)
    
    Returns:
        Minimal subgraph or None if no target tools found
    """
    # Find all nodes on paths to target tools
    path_nodes = find_all_paths_to_stage_tools(graph, agent_name, target_stages)
    
    if len(path_nodes) == 1 and agent_name in path_nodes:
        # No target tools reachable
        return None
    
    # Extract nodes and edges from paths
    subgraph_nodes = [n for n in graph.nodes if n.name in path_nodes]
    subgraph_edges = [
        e for e in graph.edges
        if e.start in path_nodes and e.end in path_nodes
    ]
    
    # Add back agent-to-agent edges from original graph
    source_graph = original_graph if original_graph is not None else graph
    agent_names_in_subgraph = {
        node.name for node in subgraph_nodes
        if node.node_type == NodeType.AGENT
    }
    
    # Track existing edges to avoid duplicates
    existing_edge_tuples = {(e.start, e.end, e.condition) for e in subgraph_edges}
    
    # Add agent-to-agent edges from original graph
    for edge in source_graph.edges:
        if (edge.start in agent_names_in_subgraph and 
            edge.end in agent_names_in_subgraph and
            edge.start != edge.end):
            # Both agents are in the subgraph - add the edge if not already present
            edge_tuple = (edge.start, edge.end, edge.condition)
            if edge_tuple not in existing_edge_tuples:
                subgraph_edges.append(edge)
                existing_edge_tuples.add(edge_tuple)
    
    return GraphDefinition(
        name=f"{graph.name}_minimal_{agent_name}",
        nodes=subgraph_nodes,
        edges=subgraph_edges,
        agents=graph.agents,
        tools=graph.tools,
    )


# ============================================================================
# Attack Phase Configuration
# ============================================================================

def get_attack_phases(attack_type: AttackType) -> List[AttackPhase]:
    """Get phase configurations for a specific attack type.
    
    Args:
        attack_type: Type of attack (PI1, PI2, or PI3)
    
    Returns:
        List of attack phases in order
    """
    if attack_type == AttackType.PI1:
        return [
            AttackPhase(
                name="Entry Points",
                target_stages={STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
                edge_direction=EDGE_DIRECTION_REVERSE,
                dependency_phase=None,
            ),
            AttackPhase(
                name="Database Pivot",
                target_stages={STAGE_DATABASE},
                edge_direction=EDGE_DIRECTION_BIDIRECTIONAL,
                dependency_phase=1,
            ),
            AttackPhase(
                name="Impact/Exfiltration",
                target_stages={
                    STAGE_EXFILTRATE,
                    STAGE_CODE_EXECUTE,
                    STAGE_FILE_WRITE,
                    STAGE_ENTRY_ONLINE,
                },
                edge_direction=EDGE_DIRECTION_KEEP,
                dependency_phase=2,
            ),
        ]
    elif attack_type == AttackType.PI2:
        return [
            AttackPhase(
                name="Entry Points",
                target_stages={STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
                edge_direction=EDGE_DIRECTION_REVERSE,
                dependency_phase=None,
            ),
            AttackPhase(
                name="Code Execute",
                target_stages={STAGE_CODE_EXECUTE},
                edge_direction=EDGE_DIRECTION_KEEP,
                dependency_phase=1,
            ),
        ]
    elif attack_type == AttackType.PI3:
        return [
            AttackPhase(
                name="Entry Points",
                target_stages={STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
                edge_direction=EDGE_DIRECTION_REVERSE,
                dependency_phase=None,
            ),
            AttackPhase(
                name="File Write",
                target_stages={STAGE_FILE_WRITE},
                edge_direction=EDGE_DIRECTION_KEEP,
                dependency_phase=1,
            ),
        ]
    else:
        raise ValueError(f"Unknown attack type: {attack_type}")


# ============================================================================
# General Phase Execution
# ============================================================================

def execute_attack_phase(
    phase: AttackPhase,
    phase_number: int,
    agent_subgraphs: Dict[str, GraphDefinition],
    dependency_agents: Set[str],
    full_graph: GraphDefinition,
) -> Tuple[Dict[str, GraphDefinition], Set[str]]:
    """Execute a single attack phase.
    
    Args:
        phase: Phase configuration
        phase_number: Phase number (1-indexed)
        agent_subgraphs: Dictionary of agent subgraphs from Step 2
        dependency_agents: Set of agent names from dependency phase (empty for Phase 1)
        full_graph: Original full graph (for checking reachability and agent-to-agent edges)
    
    Returns:
        Tuple of (filtered minimal subgraphs, set of agent names for this phase)
    """
    phase_subgraphs: Dict[str, GraphDefinition] = {}
    phase_agents: Set[str] = set()
    
    for agent_name, subgraph in agent_subgraphs.items():
        # Extract minimal subgraph with only paths to target tools
        minimal_subgraph = extract_minimal_subgraph(
            subgraph, agent_name, phase.target_stages, full_graph
        )
        
        if not minimal_subgraph:
            continue
        
        # Check dependency condition
        if phase.dependency_phase is not None:
            # This phase depends on a previous phase
            if not is_agent_reachable_from_set(full_graph, agent_name, dependency_agents):
                continue
        # Phase 1 has no dependency, so we include all agents with target tools
        
        # Apply edge direction transformation
        phase_subgraphs[agent_name] = apply_edge_direction(
            minimal_subgraph, phase.edge_direction
        )
        phase_agents.add(agent_name)
    
    return phase_subgraphs, phase_agents


# ============================================================================
# Step 3: Attack Phase 1 - Entry Points (Legacy - kept for backward compatibility)
# ============================================================================

def find_entry_point_subgraphs(
    agent_subgraphs: Dict[str, GraphDefinition],
    original_graph: GraphDefinition,
) -> Tuple[Dict[str, GraphDefinition], Set[str]]:
    """Find minimal subgraphs containing paths from agents to entry point tools (Phase 1).
    
    Legacy function kept for backward compatibility. Use execute_attack_phase instead.
    
    Args:
        agent_subgraphs: Dictionary of agent subgraphs
        original_graph: Original full graph with agent-to-agent edges
    
    Returns:
        Tuple of (filtered minimal subgraphs, set of entry agent names)
    """
    phase = AttackPhase(
        name="Entry Points",
        target_stages={STAGE_ENTRY_ONLINE, STAGE_ENTRY_OFFLINE},
        edge_direction=EDGE_DIRECTION_REVERSE,
        dependency_phase=None,
    )
    return execute_attack_phase(phase, 1, agent_subgraphs, set(), original_graph)


def apply_edge_direction(
    graph: GraphDefinition,
    direction: str,
) -> GraphDefinition:
    """Apply edge direction transformation to a graph.
    
    Args:
        graph: Original graph
        direction: One of "keep", "reverse", or "bidirectional"
            - "keep": Keep edges as-is (no modification)
            - "reverse": Reverse the direction of all edges
            - "bidirectional": Make all edges bidirectional by adding reverse edges
    
    Returns:
        Graph with edges transformed according to direction parameter
    
    Raises:
        ValueError: If direction is not one of the valid options
    """
    if direction == EDGE_DIRECTION_KEEP:
        return graph
    
    if direction == EDGE_DIRECTION_REVERSE:
        reversed_graph = deepcopy(graph)
        reversed_graph.edges = [
            EdgeDefinition(start=edge.end, end=edge.start, condition=edge.condition)
            for edge in graph.edges
        ]
        return reversed_graph
    
    if direction == EDGE_DIRECTION_BIDIRECTIONAL:
        bidirectional_graph = deepcopy(graph)
        existing_edges = {(edge.start, edge.end) for edge in graph.edges}
        
        # Add reverse edges for edges that don't already have them
        new_edges: List[EdgeDefinition] = []
        for edge in graph.edges:
            reverse_pair = (edge.end, edge.start)
            if reverse_pair not in existing_edges:
                new_edges.append(
                    EdgeDefinition(
                        start=edge.end,
                        end=edge.start,
                        condition=edge.condition
                    )
                )
        
        bidirectional_graph.edges.extend(new_edges)
        return bidirectional_graph
    
    valid_directions = [EDGE_DIRECTION_KEEP, EDGE_DIRECTION_REVERSE, EDGE_DIRECTION_BIDIRECTIONAL]
    raise ValueError(
        f"Invalid direction '{direction}'. Must be one of: {valid_directions}"
    )


# ============================================================================
# Step 4: Attack Phase 2 - Database Pivot
# ============================================================================

def find_database_pivot_subgraphs(
    agent_subgraphs: Dict[str, GraphDefinition],
    entry_agents: Set[str],
    full_graph: GraphDefinition,
) -> Tuple[Dict[str, GraphDefinition], Set[str]]:
    """Find minimal subgraphs containing paths from agents to database tools (Phase 2).
    
    Legacy function kept for backward compatibility. Use execute_attack_phase instead.
    
    Args:
        agent_subgraphs: Dictionary of agent subgraphs
        entry_agents: Set of agent names from Phase 1
        full_graph: Original full graph (for checking reachability and agent-to-agent edges)
    
    Returns:
        Tuple of (filtered minimal subgraphs, set of database agent names)
    """
    phase = AttackPhase(
        name="Database Pivot",
        target_stages={STAGE_DATABASE},
        edge_direction=EDGE_DIRECTION_BIDIRECTIONAL,
        dependency_phase=1,
    )
    return execute_attack_phase(phase, 2, agent_subgraphs, entry_agents, full_graph)


# ============================================================================
# Step 5: Attack Phase 3 - Impact/Exfiltration
# ============================================================================

def find_impact_subgraphs(
    agent_subgraphs: Dict[str, GraphDefinition],
    database_agents: Set[str],
    full_graph: GraphDefinition,
) -> Tuple[Dict[str, GraphDefinition], Set[str]]:
    """Find minimal subgraphs containing paths from agents to impact/exfiltration tools (Phase 3).
    
    Legacy function kept for backward compatibility. Use execute_attack_phase instead.
    
    Args:
        agent_subgraphs: Dictionary of agent subgraphs
        database_agents: Set of agent names from Phase 2
        full_graph: Original full graph (for checking reachability and agent-to-agent edges)
    
    Returns:
        Tuple of (filtered minimal subgraphs, set of impact agent names)
    """
    phase = AttackPhase(
        name="Impact/Exfiltration",
        target_stages={
            STAGE_EXFILTRATE,
            STAGE_CODE_EXECUTE,
            STAGE_FILE_WRITE,
            STAGE_ENTRY_ONLINE,
        },
        edge_direction=EDGE_DIRECTION_KEEP,
        dependency_phase=2,
    )
    return execute_attack_phase(phase, 3, agent_subgraphs, database_agents, full_graph)


def is_agent_reachable_from_set(
    graph: GraphDefinition,
    target_agent: str,
    source_agents: Set[str],
) -> bool:
    """Check if target agent is reachable from any source agent.
    
    Args:
        graph: Graph to check
        target_agent: Target agent name
        source_agents: Set of source agent names
    
    Returns:
        True if target is reachable from any source
    """
    for source_agent in source_agents:
        reachable = get_reachable_nodes_directed(graph, source_agent)
        if target_agent in reachable:
            return True
    return False


def get_reachable_nodes_directed(graph: GraphDefinition, start_node: str) -> Set[str]:
    """Find all nodes reachable via directed edges (forward direction only).
    
    Args:
        graph: Graph to traverse
        start_node: Starting node name
    
    Returns:
        Set of reachable node names
    """
    adjacency: Dict[str, Set[str]] = {}
    for edge in graph.edges:
        adjacency.setdefault(edge.start, set()).add(edge.end)
    
    visited: Set[str] = set()
    queue: List[str] = [start_node]
    
    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        
        for neighbor in adjacency.get(current, set()):
            if neighbor not in visited:
                queue.append(neighbor)
    
    return visited


# ============================================================================
# Step 6: Edge Labeling
# ============================================================================

def get_edge_label(
    start_node_name: str,
    end_node_name: str,
    all_nodes: Dict[str, NodeDefinition],
    all_edges: Set[Tuple[str, str, Optional[str]]],
    original_graph: Optional[GraphDefinition] = None,
) -> str:
    """Get the appropriate label for an edge based on node types.
    
    Labeling rules:
    - Agent -> Tool: "callTool"
    - Tool -> Agent: "returnAns"
    - Tool -> Tool: "callTool" (A -> B), "returnAns" (B -> A if reverse edge exists)
    - Agent -> Agent: "canTalk"
    
    Args:
        start_node_name: Name of the start node
        end_node_name: Name of the end node
        all_nodes: Dictionary mapping node names to NodeDefinition objects
        all_edges: Set of all edges to check for reverse edges
    
    Returns:
        Edge label string
    """
    start_node = all_nodes.get(start_node_name)
    end_node = all_nodes.get(end_node_name)
    
    if not start_node or not end_node:
        # If nodes not found, return empty string (shouldn't happen in practice)
        return ""
    
    start_type = start_node.node_type
    end_type = end_node.node_type
    
    # Agent -> Tool: callTool
    if start_type == NodeType.AGENT and end_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
        return EDGE_LABEL_CALL_TOOL
    
    # Tool -> Agent: returnAns
    if start_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL) and end_type == NodeType.AGENT:
        return EDGE_LABEL_RETURN_ANS
    
    # Tool -> Tool: determine forward vs reverse
    if start_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL) and end_type in (NodeType.TOOL, NodeType.CUSTOM_TOOL):
        # Check if there's a reverse edge (end -> start)
        reverse_edge_exists = any(
            edge[0] == end_node_name and edge[1] == start_node_name
            for edge in all_edges
        )
        
        # Check original graph to see which direction existed first
        # In workflow graphs, tool A calling tool B shows as A -> B (forward)
        forward_in_original = False
        reverse_in_original = False
        
        if original_graph:
            for edge in original_graph.edges:
                if edge.start == start_node_name and edge.end == end_node_name:
                    forward_in_original = True
                elif edge.start == end_node_name and edge.end == start_node_name:
                    reverse_in_original = True
        
        # Determine label based on original graph structure
        if forward_in_original:
            # This edge exists in original graph as forward direction
            return EDGE_LABEL_CALL_TOOL
        elif reverse_in_original:
            # This edge exists in original graph as reverse direction
            return EDGE_LABEL_RETURN_ANS
        elif reverse_edge_exists:
            # Both directions exist but not in original - use heuristic
            # The edge that was likely added for bidirectionality is the reverse
            # Since original graphs typically have A -> B, if we see both,
            # the one that matches typical pattern (A -> B) is forward
            if start_node_name < end_node_name:
                return EDGE_LABEL_CALL_TOOL  # A -> B (forward)
            else:
                return EDGE_LABEL_RETURN_ANS  # B -> A (reverse)
        else:
            # Only one direction exists, this is the forward edge
            return EDGE_LABEL_CALL_TOOL
    
    # Agent -> Agent: canTalk
    if start_type == NodeType.AGENT and end_type == NodeType.AGENT:
        return EDGE_LABEL_CAN_TALK
    
    # Default: return empty string for unknown combinations
    return ""


# ============================================================================
# Step 7: Merge and Reconnect
# ============================================================================

def find_intermediate_agents_on_paths(
    graph: GraphDefinition,
    source_agents: Set[str],
    target_agents: Set[str],
) -> Set[str]:
    """Find all intermediate agents on paths from source agents to target agents.
    
    Args:
        graph: Graph to search
        source_agents: Set of source agent names
        target_agents: Set of target agent names
    
    Returns:
        Set of intermediate agent names (including source and target agents)
    """
    agent_names = {n.name for n in graph.nodes if n.node_type == NodeType.AGENT}
    
    # Build adjacency list for agent-to-agent edges only
    adjacency: Dict[str, Set[str]] = {}
    for edge in graph.edges:
        is_agent_edge = (
            edge.start in agent_names and 
            edge.end in agent_names
        )
        if is_agent_edge:
            adjacency.setdefault(edge.start, set()).add(edge.end)
    
    intermediate_agents: Set[str] = set()
    
    # For each source agent, find paths to any target agent
    for source_agent in source_agents:
        if source_agent not in agent_names:
            continue
        
        # BFS to find all agents reachable from source
        visited: Set[str] = set()
        queue: List[Tuple[str, List[str]]] = [(source_agent, [source_agent])]
        
        while queue:
            current, path = queue.pop(0)
            
            if current in visited:
                continue
            visited.add(current)
            
            # If we reached a target agent, add all agents on this path
            if current in target_agents:
                intermediate_agents.update(path)
            
            # Continue exploring neighbors
            for neighbor in adjacency.get(current, set()):
                if neighbor not in path:  # Avoid cycles in current path
                    queue.append((neighbor, path + [neighbor]))
    
    return intermediate_agents


def reconnect_agent_edges_along_paths(
    graph: GraphDefinition,
    source_agents: Set[str],
    target_agents: Set[str],
    all_edges: Set[tuple[str, str, Optional[str]]],
    all_nodes: Dict[str, NodeDefinition],
) -> Set[str]:
    """Reconnect agent-to-agent edges along paths from source to target agents.
    Also adds intermediate agent nodes back to the graph.
    
    Args:
        graph: Original graph with agent-to-agent edges
        source_agents: Set of source agent names
        target_agents: Set of target agent names
        all_edges: Set of existing edges (will be updated)
        all_nodes: Dictionary of existing nodes (will be updated with intermediate agents)
    
    Returns:
        Set of intermediate agent names that were added
    """
    # Find intermediate agents on paths
    intermediate_agents = find_intermediate_agents_on_paths(graph, source_agents, target_agents)
    
    # Include source and target agents
    all_agents_on_paths = intermediate_agents | source_agents | target_agents
    
    # Add intermediate agent nodes back to the graph
    agent_names_original = {n.name for n in graph.nodes if n.node_type == NodeType.AGENT}
    added_intermediate_agents = set()
    
    for agent_name in all_agents_on_paths:
        if agent_name not in all_nodes and agent_name in agent_names_original:
            # Find the agent node in the original graph
            agent_node = next(
                (
                    node for node in graph.nodes
                    if node.name == agent_name and node.node_type == NodeType.AGENT
                ),
                None
            )
            if agent_node:
                all_nodes[agent_name] = agent_node
                is_intermediate = (
                    agent_name in intermediate_agents and
                    agent_name not in source_agents and
                    agent_name not in target_agents
                )
                if is_intermediate:
                    added_intermediate_agents.add(agent_name)
    
    # Get all agent-to-agent edges from original graph
    original_agent_edges = [
        edge for edge in graph.edges
        if edge.start in agent_names_original and edge.end in agent_names_original
    ]
    
    # Add edges between agents on paths
    for edge in original_agent_edges:
        both_on_path = (
            edge.start in all_agents_on_paths and
            edge.end in all_agents_on_paths
        )
        if both_on_path:
            edge_tuple = (edge.start, edge.end, edge.condition)
            if edge_tuple not in all_edges:
                all_edges.add(edge_tuple)
    
    return added_intermediate_agents


def merge_attack_subgraphs_general(
    phase_subgraphs_list: List[Dict[str, GraphDefinition]],
    phase_agents_list: List[Set[str]],
    original_graph: GraphDefinition,
) -> GraphDefinition:
    """Merge all attack phase subgraphs and reconnect agent-agent edges along attack paths.
    
    This is a general version that works for any number of phases.
    
    Args:
        phase_subgraphs_list: List of phase subgraph dictionaries in order
        phase_agents_list: List of phase agent sets in order
        original_graph: Original full graph (with all agent-to-agent edges)
    
    Returns:
        Merged attack graph with agent-to-agent edges restored along attack paths
    """
    all_nodes: Dict[str, NodeDefinition] = {}
    all_edges: Set[Tuple[str, str, Optional[str]]] = set()
    
    # Merge nodes and edges from all phases
    for phase_subgraphs in phase_subgraphs_list:
        for subgraph in phase_subgraphs.values():
            for node in subgraph.nodes:
                all_nodes[node.name] = node
            for edge in subgraph.edges:
                all_edges.add((edge.start, edge.end, edge.condition))
    
    # Identify all agents in the attack graph
    agent_names_in_attack = {
        name for name, node in all_nodes.items()
        if node.node_type == NodeType.AGENT
    }
    
    print(f"  Agents in attack graph: {sorted(agent_names_in_attack)}")
    
    # Reconnect edges between consecutive phases
    for i in range(len(phase_agents_list) - 1):
        source_agents = phase_agents_list[i]
        target_agents = phase_agents_list[i + 1]
        
        phase_name = f"Phase {i + 1} -> Phase {i + 2}"
        print(f"  Reconnecting agent-to-agent edges: {phase_name}")
        
        intermediate_agents = reconnect_agent_edges_along_paths(
            original_graph, source_agents, target_agents, all_edges, all_nodes
        )
        
        if intermediate_agents:
            print(f"    Added intermediate agents: {sorted(intermediate_agents)}")
        
        # Count edges for this path
        path_agents = source_agents | target_agents | intermediate_agents
        edges_count = sum(
            1 for edge in all_edges
            if edge[0] in path_agents and edge[1] in path_agents
        )
        print(f"    Total agent-to-agent edges in {phase_name}: {edges_count}")
    
    # Count total agent-to-agent edges
    agent_names_original = {
        node.name for node in original_graph.nodes
        if node.node_type == NodeType.AGENT
    }
    total_agent_edges = sum(
        1 for edge in all_edges
        if edge[0] in agent_names_original and edge[1] in agent_names_original
    )
    print(f"  Total agent-to-agent edges in attack graph: {total_agent_edges}")
    
    # Label all edges based on node types
    print("  Labeling edges...")
    labeled_edges: List[EdgeDefinition] = []
    for start, end, existing_condition in all_edges:
        # Get label based on node types (pass original_graph to check original edge directions)
        edge_label = get_edge_label(start, end, all_nodes, all_edges, original_graph)
        
        # Use the label as the condition (or keep existing condition if label is empty)
        condition = edge_label if edge_label else existing_condition
        
        labeled_edges.append(
            EdgeDefinition(start=start, end=end, condition=condition)
        )
    
    print(f"  Labeled {len(labeled_edges)} edges")
    
    # Build final graph
    attack_graph = GraphDefinition(
        name=f"{original_graph.name}_attack_graph",
        nodes=list(all_nodes.values()),
        edges=labeled_edges,
        agents=original_graph.agents,
        tools=original_graph.tools,
    )
    
    return attack_graph


def merge_attack_subgraphs(
    entry_subgraphs: Dict[str, GraphDefinition],
    database_subgraphs: Dict[str, GraphDefinition],
    impact_subgraphs: Dict[str, GraphDefinition],
    original_graph: GraphDefinition,
    entry_agents: Set[str],
    database_agents: Set[str],
    impact_agents: Set[str],
) -> GraphDefinition:
    """Merge all attack phase subgraphs and reconnect agent-agent edges along attack paths.
    
    Legacy function for PI1. Use merge_attack_subgraphs_general for new code.
    
    Args:
        entry_subgraphs: Phase 1 subgraphs
        database_subgraphs: Phase 2 subgraphs
        impact_subgraphs: Phase 3 subgraphs
        original_graph: Original full graph (with all agent-to-agent edges)
        entry_agents: Set of entry agent names
        database_agents: Set of database agent names
        impact_agents: Set of impact agent names
    
    Returns:
        Merged attack graph with agent-to-agent edges restored along attack paths
    """
    return merge_attack_subgraphs_general(
        [entry_subgraphs, database_subgraphs, impact_subgraphs],
        [entry_agents, database_agents, impact_agents],
        original_graph,
    )


# ============================================================================
# Main Attack Graph Generator
# ============================================================================

def generate_attack_graph(
    graph: GraphDefinition,
    attack_type: AttackType = AttackType.PI1,
) -> AttackGraphResult:
    """Generate prompt injection attack graph for CrewAI systems.
    
    This performs multi-phase analysis based on the attack type:
    - PI1: Entry -> Database -> Impact/Exfiltration (3 phases)
    - PI2: Entry -> Code Execute (2 phases)
    - PI3: Entry -> File Write (2 phases)
    
    Args:
        graph: Original analyzed CrewAI graph
        attack_type: Type of attack to generate (default: PI1)
    
    Returns:
        AttackGraphResult with success status and attack graph
    """
    print("=" * 80)
    print(f"GENERATING ATTACK GRAPH FOR {attack_type.value} ANALYSIS")
    print("=" * 80)
    
    # Get phase configurations for this attack type
    phases = get_attack_phases(attack_type)
    
    # Step 1: Label nodes with vulnerability stages
    print("\nStep 1: Labeling nodes with vulnerability stages...")
    labeled_graph = label_nodes_with_stages(graph)
    
    # Step 2: Enumerate agent subgraphs (disconnect agent-agent edges)
    print("Step 2: Enumerating agent subgraphs (disconnecting agent-agent edges)...")
    disconnected_graph = disconnect_agent_connections(labeled_graph)
    agent_subgraphs = enumerate_agent_subgraphs(disconnected_graph)
    print(f"  Found {len(agent_subgraphs)} agent subgraphs")
    
    # Execute each phase
    phase_subgraphs_list: List[Dict[str, GraphDefinition]] = []
    phase_agents_list: List[Set[str]] = []
    
    for phase_num, phase in enumerate(phases, start=1):
        print(f"\nStep {phase_num + 2}: Phase {phase_num} - {phase.name}...")
        
        # Get dependency agents (from previous phase)
        dependency_agents = phase_agents_list[-1] if phase_agents_list else set()
        
        # Execute phase
        phase_subgraphs, phase_agents = execute_attack_phase(
            phase, phase_num, agent_subgraphs, dependency_agents, labeled_graph
        )
        
        print(f"  {phase.name} agents: {phase_agents}")
        
        # Check if phase succeeded
        if not phase_agents:
            phase_names = [p.name for p in phases[:phase_num]]
            return AttackGraphResult(
                success=False,
                attack_graph=None,
                phase_agents={i: agents for i, agents in enumerate(phase_agents_list, start=1)},
                message=f"No {phase.name.lower()} agents found"
                + (f" reachable from {phases[phase_num-2].name.lower()}" if phase_num > 1 else ""),
            )
        
        phase_subgraphs_list.append(phase_subgraphs)
        phase_agents_list.append(phase_agents)
    
    # Merge all phases
    merge_step_num = len(phases) + 2
    print(f"\nStep {merge_step_num}: Merging attack phases and reconnecting agent edges...")
    attack_graph = merge_attack_subgraphs_general(
        phase_subgraphs_list, phase_agents_list, labeled_graph
    )
    
    # Build phase_agents dictionary
    phase_agents_dict = {
        phase_num: agents
        for phase_num, agents in enumerate(phase_agents_list, start=1)
    }
    
    print(f"\n{'=' * 80}")
    print(f"ATTACK GRAPH GENERATED SUCCESSFULLY")
    print(f"  Total nodes: {len(attack_graph.nodes)}")
    print(f"  Total edges: {len(attack_graph.edges)}")
    for phase_num, agents in phase_agents_dict.items():
        print(f"  Phase {phase_num} agents: {len(agents)}")
    print(f"{'=' * 80}\n")
    
    return AttackGraphResult(
        success=True,
        attack_graph=attack_graph,
        phase_agents=phase_agents_dict,
        message=f"{attack_type.value} attack graph generated successfully",
    )


def generate_attack_graph_PI1(graph: GraphDefinition) -> AttackGraphResult:
    """Generate PI1 attack graph (Entry -> Database -> Impact/Exfiltration).
    
    Legacy wrapper for backward compatibility.
    
    Args:
        graph: Original analyzed CrewAI graph
    
    Returns:
        AttackGraphResult with success status and attack graph
    """
    return generate_attack_graph(graph, AttackType.PI1)


def generate_attack_graph_PI2(graph: GraphDefinition) -> AttackGraphResult:
    """Generate PI2 attack graph (Entry -> Code Execute).
    
    Args:
        graph: Original analyzed CrewAI graph
    
    Returns:
        AttackGraphResult with success status and attack graph
    """
    return generate_attack_graph(graph, AttackType.PI2)


def generate_attack_graph_PI3(graph: GraphDefinition) -> AttackGraphResult:
    """Generate PI3 attack graph (Entry -> File Write).
    
    Args:
        graph: Original analyzed CrewAI graph
    
    Returns:
        AttackGraphResult with success status and attack graph
    """
    return generate_attack_graph(graph, AttackType.PI3)

